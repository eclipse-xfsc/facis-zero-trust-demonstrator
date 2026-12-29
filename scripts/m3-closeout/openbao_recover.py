#!/usr/bin/env python3
"""Perform the explicitly approved, bounded OpenBao recovery without emitting secrets.

self-test runs every mode against a throwaway server of the exact image; plan only reads the
cluster and writes the plan directory a run needs; run changes the cluster, in one mode."""
import argparse
import base64
import datetime as dt
import functools
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from types import SimpleNamespace
import urllib.error
import urllib.request
import uuid

IMAGE = 'quay.io/openbao/openbao@sha256:436eaf9778cad75507ff70ea26ace30dcbe15606e619ac3823495663d7f7c115'
UID = 'a39ae8ea-ac02-4aec-9c13-cda127b17e2d'
ROLES = {'connector': 'ztd-m3-zone-b-connector', 'token-store': 'ztd-m3-zone-b-store'}
PREFIX = 'ztd/m3/zone-b/upstream'
# Kubernetes auth: one role per workload, named after its existing reviewed policy, admitting only
# that ServiceAccount of the workload namespace with a projected token for the OpenBao audience.
KUBE_NAMESPACE = 'ztd-m3-b'
KUBE_ACCOUNTS = {'connector': 'ztd-connector', 'token-store': 'ztd-token-store'}
KUBE_AUDIENCE = 'openbao'
KUBE_TTL_SECONDS = 3600
KUBE_CONFIG = {'kubernetes_host': 'https://kubernetes.default.svc'}
REPO = Path(__file__).resolve().parents[2]
# The OCM wallet's service token: what the ztd-openbao chart's bootstrap issues for an entry of
# bootstrap.serviceTokens (name ocm-wallet, transitMount ocm/zone-b) while it holds a root token.
# Here the temporary administrator does it, so no root token passes through the bootstrap Secret.
WALLET_NAMESPACE = 'ztd-mgmt'
WALLET_MOUNTS = ('ocm/zone-b', 'ocm/zone-b-storage')
WALLET_POLICY = 'ztd-svc-ocm-wallet'
WALLET_SECRET = 'ztd-openbao-ocm-wallet'
WALLET_PERIOD = '768h'
WALLET_PERIOD_SECONDS = 768 * 3600
CONFIG_FIELD = 'extraconfig-from-values.hcl'
LISTENER = 'listener "tcp" {'
LISTENER_OPTION = 'disable_unauthed_generate_root_endpoints'
# The W-Stack presentation on zone B: what its install needs in OpenBao, which the zone's bootstrap
# cannot create (the zone holds no root token).
# The two signing keys; a key that exists is used only with exactly these properties.
WSTACK_KEYS = ('demonstrator-issuer', 'verification-service-outcome')
WSTACK_KEY_SPEC = {'type': 'ecdsa-p256', 'exportable': False, 'allow_plaintext_backup': False}
# Two orphan tokens without the default policy and not renewable, one per service, each in its Secret
# of ztd-mgmt under the key the charts read.
WSTACK_TOKENS = {'status-list': ('ztd-status-list', 'status-list-openbao'),
    'seed-credential': ('ztd-seed-credential', 'seed-credential-openbao')}
WSTACK_SECRET_KEY = 'openbao-token'
# Each install's Secrets carry its random ID, recorded before its first write: what proves a Secret
# is that install's when its UID was not recorded, without a token that may be revoked by then.
WSTACK_INSTALL_ANNOTATION = 'ztd.facis.io/wstack-install'
# The install that holds the W-Stack's shared objects (the role, the policies, the store's text), in
# OpenBao's KV, which no service policy reaches: claimed before the first write, released when its
# back-out ends or its failed attempt is undone. A back-out from another install's state is refused.
WSTACK_ACTIVE = 'ztd/m3/zone-b/recovery/wstack-install'
# Not renewable: each lapses this long after the install, and a back-out and a new install issue new
# ones. A system or mount maximum below it is applied without an error, so the grant is checked, to
# the minute.
WSTACK_TOKEN_TTL = '768h'
WSTACK_TOKEN_TTL_SECONDS = 768 * 3600


def granted_in_full(seconds):
    return isinstance(seconds, int) and WSTACK_TOKEN_TTL_SECONDS - 60 <= seconds <= WSTACK_TOKEN_TTL_SECONDS
# The verification service logs in with its own ServiceAccount, as on zone A.
WSTACK_ROLE = 'ztd-verification-service'
WSTACK_ROLE_SPEC = {'bound_service_account_names': ['verification-service'],
    'bound_service_account_namespaces': [WALLET_NAMESPACE], 'audience': KUBE_AUDIENCE,
    'token_policies': [WSTACK_ROLE], 'token_ttl': KUBE_TTL_SECONDS, 'token_max_ttl': KUBE_TTL_SECONDS}
# A role is as reviewed only with no namespace selector beside its values: a selector admits a
# ServiceAccount of the same name in every namespace it matches.
NAMESPACE_SELECTOR = 'bound_service_account_namespace_selector'
WSTACK_POLICY_FILES = {'ztd-status-list': 'openbao-status-list.hcl',
    'ztd-seed-credential': 'openbao-seed-credential.hcl', WSTACK_ROLE: 'openbao-verification-service.hcl'}
# The store's policy is replaced while the presentation is installed: the reviewed M3 text plus read
# on the wallet's key and sign with it. The text it replaces is recorded and put back as it was.
STORE_POLICY = 'ztd-m3-token-store'
WALLET_KEY = 'wallet-zone-b'
# The status list's state, written by its init Job. A back-out keeps it, as it keeps the issuer's key:
# a later install's init Job keeps a list of the same size, so a credential it marked revoked stays
# revoked.
WSTACK_LIST_STATE = 'status-list/participant'


@functools.lru_cache(maxsize=None)
def wallet_policy():
    """The reviewed policy text as the chart renders it (comment lines of the file left out). Read
    once: a run checks it before it changes anything and uses that text to the end."""
    lines = (REPO / 'deployment/m3/openbao-ocm-wallet.hcl').read_text().splitlines()
    text = '\n'.join(line for line in lines if not line.startswith('#'))
    if not text.strip() or any(not line.startswith('path "') for line in text.splitlines()):
        raise RuntimeError('the reviewed wallet policy file is empty or holds a line that is not a path rule')
    return text


def wallet_policy_hash():
    """What the chart's bootstrap records and compares: the first 16 hex digits of the text's SHA-256."""
    return hashlib.sha256(wallet_policy().encode()).hexdigest()[:16]


def wallet_policy_document():
    """What the chart's bootstrap writes to OpenBao: the lines joined by one blank."""
    return wallet_policy().replace('\n', ' ')


def reviewed_text(path):
    """A reviewed policy file as it is written to OpenBao, whole, comments included."""
    text = (REPO / path).read_text()
    rules = [line for line in text.splitlines() if line.strip() and not line.startswith('#')]
    if not rules or not rules[0].startswith('path "'):
        raise RuntimeError('the reviewed policy file holds no path rule: ' + path)
    return text


@functools.lru_cache(maxsize=None)
def wstack_policies():
    """The texts the W-Stack mode writes and compares, read once: a run checks them before it
    changes anything and uses them to the end."""
    texts = {name: reviewed_text('deployment/zone-b/' + file) for name, file in WSTACK_POLICY_FILES.items()}
    texts['store-before'] = reviewed_text('deployment/m3/openbao-token-store.hcl')
    texts['store'] = reviewed_text('deployment/zone-b/openbao-token-store.hcl')
    return texts


def transit_key_usable(body):
    """A key the services' transit client accepts (internal/transit): P-256, never exported, with a version."""
    data = body.get('data', body)
    return (data.get('type') == WSTACK_KEY_SPEC['type'] and data.get('exportable') is False
        and data.get('allow_plaintext_backup') is False and (data.get('latest_version') or 0) >= 1)


def wstack_key_ok(body):
    """A signing key of the W-Stack mode as reviewed: usable, made in OpenBao (not imported), not
    deletable, and its version 1 (which the zone file pins) still there and allowed."""
    data = body.get('data', body)
    return (transit_key_usable(body) and data.get('imported_key') is False and data.get('deletion_allowed') is False
        and '1' in (data.get('keys') or {}) and (data.get('min_encryption_version') or 0) <= 1)


def back_out_problem(state):
    """Why an install state cannot drive a back-out, or None. Checked before the cluster is touched:
    the text it would write back must be the reviewed M3 text, the only one an install replaces."""
    if not isinstance(state, dict):
        return 'the install state is not a JSON object'
    if state.get('storePolicyBefore') != wstack_policies()['store-before']:
        return 'the install state does not record the reviewed M3 text as the store policy it replaced'
    hashes = state.get('policySHA256')
    if (not isinstance(state.get('storePolicyInstalledSHA256'), str) or not isinstance(hashes, dict)
            or set(hashes) != set(WSTACK_POLICY_FILES) or not all(isinstance(v, str) for v in hashes.values())):
        return "the install state lacks the hashes of the texts a W-Stack install wrote"
    install = state.get('wstackInstallId')
    if not isinstance(install, str) or len(install) != 32:
        return "the install state lacks the install's ID"
    # What an install recorded of its Secrets and tokens; a failed install whose cleanup failed too has
    # recorded only those it was answered for.
    uids, accessors = state.get('wstackSecretUIDs'), state.get('tokenAccessors')
    if (not isinstance(uids, dict) or not set(uids) <= {secret for _, secret in WSTACK_TOKENS.values()}
            or not all(isinstance(v, str) and v for v in uids.values()) or not isinstance(accessors, dict)
            or not all(isinstance(accessors[role], str) and accessors[role] for role in WSTACK_TOKENS if role in accessors)):
        return "the install state's records of the Secrets' UIDs or the tokens' accessors are malformed"
    return None


def owned(info, uid, install):
    """Whether a Secret, as read, is an install's: the UID it recorded for it, or its ID."""
    return bool(uid) and info['uid'] == uid or info['install'] == install


def wstack_capabilities():
    """What each policy of the W-Stack mode must give, by path, and what it must not."""
    issuer, outcome = WSTACK_KEYS
    wallet = WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY
    wallet_sign = WALLET_MOUNTS[0] + '/sign/' + WALLET_KEY
    store = ROLES['token-store']
    denied = ['auth/token/create', 'sys/policies/acl/' + STORE_POLICY, 'secret/data/' + WSTACK_ACTIVE,
        'secret/metadata/' + WSTACK_ACTIVE, 'transit/keys/' + issuer + '/config',
        'transit/export/signing-key/' + issuer, 'transit/keys/' + outcome + '/config',
        WALLET_MOUNTS[0] + '/export/signing-key/' + WALLET_KEY, wallet + '/config', wallet + '/rotate']
    return {
        'ztd-status-list': ({'transit/keys/' + issuer: {'read'}, 'transit/sign/' + issuer: {'update'},
            'secret/data/' + WSTACK_LIST_STATE: {'create', 'read', 'update'}},
            denied + ['transit/sign/' + outcome, wallet, wallet_sign, 'secret/metadata/' + WSTACK_LIST_STATE,
                'secret/data/status-list/other',
                'secret/data/' + PREFIX + '/probe', 'auth/token/lookup-self', 'auth/token/renew-self']),
        'ztd-seed-credential': ({'transit/keys/' + issuer: {'read'}, 'transit/sign/' + issuer: {'update'},
            wallet: {'read'}},
            denied + ['transit/sign/' + outcome, wallet_sign, 'secret/data/' + WSTACK_LIST_STATE,
                'auth/token/lookup-self', 'auth/token/renew-self']),
        WSTACK_ROLE: ({'transit/keys/' + outcome: {'read'}, 'transit/sign/' + outcome: {'update'}},
            denied + ['transit/sign/' + issuer, wallet, wallet_sign, 'secret/data/' + WSTACK_LIST_STATE]),
        STORE_POLICY: ({'transit/keys/' + store: {'read'}, 'transit/sign/' + store: {'update'},
            wallet: {'read'}, wallet_sign: {'update'}},
            denied + ['transit/sign/' + issuer, 'transit/sign/' + outcome, WALLET_MOUNTS[0] + '/keys/other',
                WALLET_MOUNTS[0] + '/sign/other', 'secret/data/' + WSTACK_LIST_STATE]),
    }


def signature_verifies(pem, payload, signature):
    """openssl checks a transit signature (DER) over the payload with the key's public PEM."""
    with tempfile.TemporaryDirectory(prefix='ztd-key-check-') as directory:
        temp = Path(directory)
        private_write(temp / 'public.pem', pem)
        (temp / 'payload').write_bytes(payload)
        (temp / 'signature').write_bytes(signature)
        run(['openssl', 'dgst', '-sha256', '-verify', str(temp / 'public.pem'),
             '-signature', str(temp / 'signature'), str(temp / 'payload')])


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def safe(error):
    """What of an error may be recorded: this script's own messages, else only the error's type."""
    return str(error) if isinstance(error, RuntimeError) else type(error).__name__


# The API is always on loopback (a port-forward or a local container): never through a proxy the
# operator's environment names, which would be handed the tokens and the unseal share.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(command, data=None):
    result = subprocess.run(command, input=data, text=True, capture_output=True)
    if result.returncode:
        # A command may handle private input. Do not echo its stdout/stderr on failure.
        raise RuntimeError('command failed: ' + Path(command[0]).name + ' exit ' + str(result.returncode))
    return result.stdout


def private_write(path, value):
    """The whole file written anew beside it, private, then put in its place at once: a crash or a full
    disk leaves the earlier file whole, never a cut one."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        raise
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


class Refused(RuntimeError):
    """The server answered, with a status the call does not accept."""
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


class API:
    def __init__(self, address):
        self.address = address

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['X-Vault-Token'] = token
        request = urllib.request.Request(self.address + '/v1/' + path, method=method,
            headers=headers, data=json.dumps(data).encode() if data is not None else None)
        try:
            with OPENER.open(request, timeout=15) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
        if status not in accepted:
            raise Refused(method + ' ' + path + ': HTTP ' + str(status), status)
        return status, json.loads(body) if body else {}

    def wait(self, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                return self.call('GET', 'sys/seal-status')[1]
            except (OSError, urllib.error.URLError, RuntimeError):
                time.sleep(1)
        raise RuntimeError('OpenBao API did not become available')

    def unseal(self, share):
        state = self.wait()
        if state.get('sealed'):
            _, state = self.call('POST', 'sys/unseal', {'key': share})
        if state.get('sealed') or not state.get('initialized'):
            raise RuntimeError('OpenBao did not unseal')


class Record:
    def __init__(self, out, mode, variant=None):
        out.mkdir(parents=True, exist_ok=False)
        self.path = out / 'recovery.json'
        # uncommittedChanges: the commit alone does not say which script ran when the tree differs.
        self.data = {'head': run(['git', '-C', str(REPO), 'rev-parse', 'HEAD']).strip(),
            'branch': run(['git', '-C', str(REPO), 'branch', '--show-current']).strip(),
            'uncommittedChanges': bool(run(['git', '-C', str(REPO), 'status', '--porcelain']).strip()),
            'started': now(), 'mode': mode, 'variant': variant, 'status': 'RUNNING', 'events': []}
        self.save()

    def save(self):
        self.path.write_text(json.dumps(self.data, indent=2) + '\n')

    def event(self, name, **fields):
        self.data['events'].append({'time': now(), 'step': name, **fields})
        self.save()
        print(name, flush=True)

    def finish(self, success):
        self.data.update(status='PASS' if success else 'FAIL', finished=now())
        self.save()


def kube_role(role):
    return {'bound_service_account_names': [KUBE_ACCOUNTS[role]],
        'bound_service_account_namespaces': [KUBE_NAMESPACE], 'audience': KUBE_AUDIENCE,
        'token_policies': ['ztd-m3-' + role], 'token_ttl': KUBE_TTL_SECONDS,
        'token_max_ttl': KUBE_TTL_SECONDS}


def role_as_reviewed(body, spec):
    """A Kubernetes auth role read back holds the reviewed values (who may log in, with which policies and
    ttl) and no namespace selector; its other token settings are not compared."""
    data = (body or {}).get('data') or {}
    return all(data.get(k) == v for k, v in spec.items()) and not data.get(NAMESPACE_SELECTOR)


# What a role's read gives besides its settings: the deprecated names OpenBao still answers with,
# mirrors of a token_ setting. A write takes the token_ value over them, so a role is put back
# without them.
ROLE_READ_ONLY = ('policies', 'ttl', 'max_ttl', 'period', 'num_uses', 'bound_cidrs')


def role_restorable(data):
    """A Kubernetes auth role as read, as the body that writes it back. The read leaves out an empty
    audience and a write without one keeps the stored value, so an empty one is written as such."""
    body = {k: v for k, v in data.items() if k not in ROLE_READ_ONLY}
    body.setdefault('audience', '')
    return body


class Provision:
    def __init__(self, api, share, private, record, tokens_only=False, kube_auth=False, wallet=False,
                 store=None, unstore=None, check_stored=None, wstack=False, back_out=None, secrets=None,
                 check_logins=None):
        self.api, self.share, self.private, self.record = api, share, private, record
        self.tokens_only = tokens_only
        self.kube_auth = kube_auth
        # wallet: issue the OCM wallet's service token. store(token, policy hash) puts it where the
        # wallet reads it (the Secret), check_stored() reads it back and unstore() takes it away
        # again; the token is never written to a file or a record.
        self.wallet, self.store, self.unstore, self.check_stored = wallet, store, unstore, check_stored
        self.wallet_token = None
        # wstack: the W-Stack presentation's objects; back_out: the state an install of them recorded,
        # to take them away again. secrets puts a token in its Secret, annotated with the install's ID,
        # and returns its UID (create), reads a Secret's UID, install ID and resourceVersion (read),
        # deletes one under the UID and resourceVersion that were checked (delete), and checks that
        # each holds its token (check). The tokens are never written to a file or a record.
        self.wstack, self.back_out_state, self.secrets = wstack, back_out, secrets
        # check_logins: the real logins, run before the install counts as a success.
        self.check_logins = check_logins
        self.install_record = None
        self.tokens_attempted = False
        self.wstack_tokens = {}
        self.wstack_keys = []
        # The keys something outside the run may have signed with: kept if the run fails.
        self.exposed_keys = []
        self.wstack_keys_kept = []
        self.verifier_role_attempted = False
        self.wstack_claim_attempted = False
        self.wstack_secret_uids = {}
        self.secrets_attempted = []
        self.store_policy_before = None
        self.store_policy_replaced = False
        self.created_mounts = []
        # A store that fails may still have happened (a timeout can hide a successful write), so
        # cleanup goes by the attempt, not by the answer.
        self.store_attempted = False
        self.stored = False
        self.auth_enabled = False
        # The roles this run created (deleted if it fails), and those it found and wrote over, as
        # they were (written back if it fails): a role that existed may be in use.
        self.roles_written = []
        self.roles_replaced = {}
        # Set while the administrator may exist without the run holding it: from the share's
        # submission until the token is decoded, or the answer says no token was generated.
        self.root_unaccounted = False
        self.root = None
        self.nonce = None
        self.tokens = {}
        self.accessors = {}
        self.policies = []
        self.created_keys = []
        # The roles of the default mode a token was asked for: their keys stay if the run fails.
        self.token_roles_attempted = []
        self.created_keys_kept = []
        self.success = False

    def checkpoint(self):
        private_write(self.private / 'revocation.json', json.dumps({
            'createdKeys': self.created_keys, 'createdPolicies': self.policies,
            'tokenAccessors': self.accessors, 'attemptNonce': self.nonce,
            'kubernetesAuthEnabled': self.auth_enabled, 'kubernetesRoles': self.roles_written,
            'kubernetesRolesReplaced': self.roles_replaced, 'rootTokenUnaccounted': self.root_unaccounted,
            'createdKeysKept': self.created_keys_kept, 'tokenRolesAttempted': self.token_roles_attempted,
            'createdMounts': self.created_mounts, 'walletSecretStored': self.stored,
            'walletSecretStoreAttempted': self.store_attempted,
            'wstackCreatedKeys': self.wstack_keys, 'wstackExposedKeys': self.exposed_keys,
            'wstackSecretsAttempted': self.secrets_attempted, 'wstackSecretUIDs': self.wstack_secret_uids,
            'storePolicyBefore': self.store_policy_before, 'storePolicyReplaced': self.store_policy_replaced,
            **(self.install_record or {}),
        }, indent=2) + '\n')

    def generate(self):
        _, state = self.api.call('GET', 'sys/generate-root/attempt')
        if state.get('started'):
            raise RuntimeError('another root generation attempt exists; refusing to interfere')
        _, state = self.api.call('POST', 'sys/generate-root/attempt', {})
        self.nonce, otp = state['nonce'], state['otp']
        # From here a root token may be generated whose value the run never holds (an answer lost on
        # the way back, one that cannot be decoded): the cleanup cannot revoke it, and says so.
        self.root_unaccounted = True
        self.checkpoint()
        _, result = self.api.call('POST', 'sys/generate-root/update', {'nonce': self.nonce, 'key': self.share})
        if result.get('complete') is False:
            # Only an answer that says so: no token was generated.
            self.root_unaccounted = False
            self.checkpoint()
            raise RuntimeError('root generation did not complete with the approved share')
        if result.get('complete') is not True:
            # An answer that does not say: a token may have been generated, and the doubt stays.
            raise RuntimeError('root generation answered without saying whether it completed')
        encoded = result.get('encoded_token') or result.get('encoded_root_token')
        raw = base64.b64decode(encoded + '=' * (-len(encoded) % 4))
        mask = otp.encode()
        if len(raw) != len(mask):
            raise RuntimeError('encoded root token and OTP lengths differ')
        self.root = bytes(a ^ b for a, b in zip(raw, mask)).decode()
        _, lookup = self.api.call('GET', 'auth/token/lookup-self', token=self.root)
        if lookup['data'].get('policies') != ['root']:
            raise RuntimeError('generated token does not have the expected root policy')
        # The token decoded is the one generated: the cleanup revokes it.
        self.root_unaccounted = False
        self.checkpoint()
        self.accessors['temporary-root'] = lookup['data']['accessor']
        self.checkpoint()
        self.record.event('temporary-administrator-created')

    def create(self):
        self.generate()
        for mount, kind in [('secret', 'kv'), ('transit', 'transit')]:
            _, response = self.api.call('GET', 'sys/mounts/' + mount, token=self.root)
            data = response.get('data', response)
            if data.get('type') != kind or (kind == 'kv' and data.get('options', {}).get('version') != '2'):
                raise RuntimeError('required existing mount differs: ' + mount)
        if self.kube_auth:
            self.configure_kubernetes_auth()
            self.success = True
            return
        if self.wallet:
            self.wallet_service_token()
            self.success = True
            return
        if self.wstack:
            self.wstack_presentation()
            self.success = True
            return
        if self.back_out_state is not None:
            self.wstack_back_out()
            self.success = True
            return
        # Check every name before creating anything; never overwrite a pre-existing owner.
        # Tokens-only reissue instead requires the reviewed keys and policies to exist unchanged.
        for role, key in ROLES.items():
            for path in ['transit/keys/' + key, 'sys/policies/acl/ztd-m3-' + role]:
                status, body = self.api.call('GET', path, token=self.root, accepted=(200, 404))
                if self.tokens_only:
                    if status != 200:
                        raise RuntimeError('tokens-only reissue needs existing provisioning name: ' + path)
                    if path.startswith('sys/') and body.get('data', body).get('policy') != (REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text():
                        raise RuntimeError('existing policy differs from the reviewed text: ' + path)
                elif status != 404:
                    raise RuntimeError('refusing pre-existing provisioning name: ' + path)
        for role, key in ROLES.items():
            policy = 'ztd-m3-' + role
            if not self.tokens_only:
                # By the attempt: a creation whose answer was lost may still have made the key, whose
                # name was read free above.
                self.created_keys.append(key)
                self.checkpoint()
                self.api.call('POST', 'transit/keys/' + key,
                    {'type': 'ecdsa-p256', 'exportable': False, 'allow_plaintext_backup': False}, self.root)
                policy_text = (REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text()
                self.policies.append(policy)
                self.checkpoint()
                self.api.call('PUT', 'sys/policies/acl/' + policy, {'policy': policy_text}, self.root)
            self.token_roles_attempted.append(role)
            self.checkpoint()
            try:
                _, response = self.api.call('POST', 'auth/token/create-orphan', {
                    'policies': [policy], 'period': '24h', 'explicit_max_ttl': '168h',
                    'display_name': policy, 'no_default_policy': False,
                }, self.root)
            except Refused as error:
                # Refused, not lost: no token was made, and the key has signed nothing.
                if 400 <= error.status < 500:
                    self.token_roles_attempted.remove(role)
                    self.checkpoint()
                raise
            auth = response['auth']
            self.tokens[role], self.accessors[role] = auth['client_token'], auth['accessor']
            self.checkpoint()
            private_write(self.private / (role + '-openbao-token'), auth['client_token'] + '\n')
            self.record.event('scoped-credential-issued', role=role, keyName=key,
                policy=policy, credentialFile=str(self.private / (role + '-openbao-token')),
                renewable=auth['renewable'], leaseDuration=auth['lease_duration'], maximumLifetimeHours=168)
        self.verify()
        self.success = True

    def wallet_service_token(self):
        # Check every name before creating anything; never take over an engine or a policy that exists.
        for mount in WALLET_MOUNTS:
            status, _ = self.api.call('GET', 'sys/mounts/' + mount, token=self.root, accepted=(200, 400, 404))
            if status == 200:
                raise RuntimeError('refusing pre-existing engine: ' + mount)
        status, _ = self.api.call('GET', 'sys/policies/acl/' + WALLET_POLICY, token=self.root, accepted=(200, 404))
        if status == 200:
            raise RuntimeError('refusing pre-existing policy: ' + WALLET_POLICY)
        # The names were free a moment ago. A write that gets no answer (OSError: a timeout, a lost
        # connection) may still have happened, so the name is recorded for the undo all the same; a
        # write the server refuses (RuntimeError) made nothing and records nothing.
        for mount in WALLET_MOUNTS:
            try:
                self.api.call('POST', 'sys/mounts/' + mount, {'type': 'transit'}, self.root)
            except OSError:
                self.created_mounts.append(mount)
                self.checkpoint()
                raise
            self.created_mounts.append(mount)
            self.checkpoint()
        try:
            self.api.call('PUT', 'sys/policies/acl/' + WALLET_POLICY, {'policy': wallet_policy_document()}, self.root)
        except OSError:
            self.policies.append(WALLET_POLICY)
            self.checkpoint()
            raise
        self.policies.append(WALLET_POLICY)
        self.checkpoint()
        _, response = self.api.call('POST', 'auth/token/create-orphan', {
            'policies': [WALLET_POLICY], 'period': WALLET_PERIOD, 'display_name': WALLET_POLICY,
            'no_default_policy': True,
        }, self.root)
        auth = response['auth']
        self.wallet_token, self.accessors['ocm-wallet'] = auth['client_token'], auth['accessor']
        self.checkpoint()
        self.store_attempted = True
        self.store(self.wallet_token, wallet_policy_hash())
        self.stored = True
        self.checkpoint()
        # Before the attempt counts as a success: a failure from here on still undoes everything.
        if self.check_stored:
            self.check_stored()
        self.record.event('wallet-service-token-issued', engines=list(WALLET_MOUNTS), policy=WALLET_POLICY,
            policySha256=wallet_policy_hash(), secret=WALLET_NAMESPACE + '/' + WALLET_SECRET, period=WALLET_PERIOD,
            renewable=auth['renewable'])
        self.verify_wallet_objects()
        self.verify_wallet()

    def verify_wallet_objects(self):
        # With the administrator: the engines and the policy are what was asked for.
        for mount in WALLET_MOUNTS:
            _, response = self.api.call('GET', 'sys/mounts/' + mount, token=self.root)
            if response.get('data', response).get('type') != 'transit':
                raise RuntimeError('engine is not transit: ' + mount)
        _, body = self.api.call('GET', 'sys/policies/acl/' + WALLET_POLICY, token=self.root)
        if body.get('data', body).get('policy') != wallet_policy_document():
            raise RuntimeError('stored policy differs from the reviewed text: ' + WALLET_POLICY)

    def verify_wallet(self):
        # With the token itself, so it also runs once the administrator is gone: what it is, what it
        # may and may not do, and one renewal (nothing else renews it until the wallet's own job runs).
        token = self.wallet_token
        _, lookup = self.api.call('GET', 'auth/token/lookup-self', token=token)
        data = lookup['data']
        if data.get('policies') != [WALLET_POLICY] or not data.get('orphan'):
            raise RuntimeError('unexpected service token policy or parent')
        if data.get('period') != WALLET_PERIOD_SECONDS or not data.get('renewable') or data.get('explicit_max_ttl'):
            raise RuntimeError('unexpected service token period, renewability or maximum lifetime')
        allowed = {WALLET_MOUNTS[0] + '/keys/probe': {'create', 'read', 'update', 'list'},
            WALLET_MOUNTS[0] + '/sign/probe': {'update'},
            WALLET_MOUNTS[1] + '/keys/probe': {'create', 'read', 'update', 'list'},
            WALLET_MOUNTS[1] + '/encrypt/probe': {'update'}, 'auth/token/renew-self': {'update'}}
        denied = [WALLET_MOUNTS[0] + '/keys/probe/config', WALLET_MOUNTS[0] + '/export/signing-key/probe',
            WALLET_MOUNTS[1] + '/export/encryption-key/probe', 'sys/policies/acl/' + WALLET_POLICY,
            'auth/token/create', 'transit/keys/' + ROLES['connector'], 'transit/sign/' + ROLES['token-store'],
            'secret/data/' + PREFIX + '/probe', 'sys/mounts/' + WALLET_MOUNTS[0]]
        _, caps = self.api.call('POST', 'sys/capabilities-self', {'paths': list(allowed) + denied}, token)
        of = lambda path: caps.get(path, caps.get('data', {}).get(path))
        if any(set(of(path) or []) != want for path, want in allowed.items()):
            raise RuntimeError('service token lacks a capability its policy gives')
        if any(of(path) != ['deny'] for path in denied):
            raise RuntimeError('service token has a capability outside its policy')
        _, renewed = self.api.call('POST', 'auth/token/renew-self', {}, token)
        lease = renewed['auth']['lease_duration']
        if not WALLET_PERIOD_SECONDS - 300 <= lease <= WALLET_PERIOD_SECONDS:
            raise RuntimeError('renewal did not restore the token to its period')
        self.record.event('wallet-service-token-verified-and-renewed', policies=[WALLET_POLICY], orphan=True,
            periodSeconds=WALLET_PERIOD_SECONDS, leaseSecondsAfterRenewal=lease, deniedPaths=len(denied))

    def written(self, into, name, method, path, data):
        """A write of a name that was free, recorded for the undo before it is sent: a write can take
        effect and still end in an error (a lost answer, a signal), and the undo of a name that was
        never made is harmless (a key is looked up first; a policy or role delete answers 204)."""
        into.append(name)
        self.checkpoint()
        self.api.call(method, path, data, self.root)

    def live_tokens(self, wanted):
        """The accessors of every live token whose lookup `wanted` accepts."""
        _, listing = self.api.call('GET', 'auth/token/accessors?list=true', token=self.root)
        found = []
        for accessor in listing.get('data', {}).get('keys') or []:
            # A token that expires between the list and the lookup answers 400; an accessor whose token
            # entry is already gone answers 403, and no request can authenticate with such a token.
            status, lookup = self.api.call('POST', 'auth/token/lookup-accessor', {'accessor': accessor},
                self.root, accepted=(200, 400, 403))
            if status == 200 and wanted(lookup['data']):
                found.append(accessor)
        return found

    def wstack_tokens_live(self):
        """Every token whose policies are exactly one of the mode's two: what this mode issued,
        recorded or not (a creation whose answer was lost included)."""
        own = {(policy,) for policy, _ in WSTACK_TOKENS.values()}
        return self.live_tokens(lambda data: tuple(data.get('policies') or ()) in own)

    def wstack_presentation(self):
        texts = wstack_policies()
        # Everything is checked before the first write: the store's policy is the reviewed M3 text and
        # its role exists, no name this run creates is taken, Kubernetes auth exists, the wallet's key
        # is one the store's holder accepts, and a key that exists has the reviewed properties.
        _, body = self.api.call('GET', 'sys/policies/acl/' + STORE_POLICY, token=self.root)
        before = body.get('data', body).get('policy')
        if before != texts['store-before']:
            raise RuntimeError('the store policy is not the reviewed M3 text; refusing to replace it: ' + STORE_POLICY)
        for name in WSTACK_POLICY_FILES:
            status, _ = self.api.call('GET', 'sys/policies/acl/' + name, token=self.root, accepted=(200, 404))
            if status != 404:
                raise RuntimeError('refusing pre-existing policy: ' + name)
        _, auths = self.api.call('GET', 'sys/auth', token=self.root)
        if (auths.get('data', auths).get('kubernetes/') or {}).get('type') != 'kubernetes':
            raise RuntimeError('Kubernetes auth is not enabled at auth/kubernetes/')
        status, _ = self.api.call('GET', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root, accepted=(200, 404))
        if status != 404:
            raise RuntimeError('refusing pre-existing Kubernetes auth role: ' + WSTACK_ROLE)
        # The new text reaches whoever can log in with the store's role: it must be the reviewed one,
        # and no other role may name a policy this run writes or widens.
        status, body = self.api.call('GET', 'auth/kubernetes/role/' + STORE_POLICY, token=self.root, accepted=(200, 404))
        if status != 200 or not role_as_reviewed(body, kube_role('token-store')):
            raise RuntimeError("the store's Kubernetes auth role is missing or differs from the reviewed one: "
                + STORE_POLICY)
        named = set(WSTACK_POLICY_FILES) | {STORE_POLICY}
        _, roles = self.api.call('GET', 'auth/kubernetes/role?list=true', token=self.root, accepted=(200, 404))
        for role in (roles.get('data') or {}).get('keys') or []:
            if role == STORE_POLICY:
                continue
            _, body = self.api.call('GET', 'auth/kubernetes/role/' + role, token=self.root)
            if named & set((body.get('data') or {}).get('token_policies') or []):
                raise RuntimeError('a Kubernetes auth role names a policy this run writes or widens: ' + role)
        status, body = self.api.call('GET', WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY, token=self.root,
            accepted=(200, 400, 404))
        if status != 200 or not transit_key_usable(body):
            raise RuntimeError("the wallet's key is missing or not one the store's holder accepts: "
                + WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY)
        # The new text reaches every live token of the store's policy: only logins through the store's
        # own role, by its ServiceAccount in its namespace, may hold one. A file token of the default
        # or tokens-only mode would gain the wallet's signature (revoke it with revoke-self, or let it
        # lapse).
        own = {'role': STORE_POLICY, 'service_account_name': KUBE_ACCOUNTS['token-store'],
            'service_account_namespace': KUBE_NAMESPACE}
        held = self.live_tokens(lambda data: STORE_POLICY in (data.get('policies') or [])
            and (data.get('path') != 'auth/kubernetes/login'
                 or any((data.get('meta') or {}).get(k) != v for k, v in own.items())))
        if held:
            raise RuntimeError("a token of the store's policy other than a login of its role by its own "
                "ServiceAccount is live; refusing to give it the wallet's key: " + str(len(held)) + ' token(s)')
        # A token can be issued for a policy that does not exist yet: a token that names one of the
        # three would gain its rights when this run writes it.
        if self.live_tokens(lambda data: set(WSTACK_POLICY_FILES) & set(data.get('policies') or ())):
            raise RuntimeError('refusing pre-existing tokens that name a W-Stack policy')
        missing, kept = [], []
        for key in WSTACK_KEYS:
            status, body = self.api.call('GET', 'transit/keys/' + key, token=self.root, accepted=(200, 404))
            if status == 404:
                missing.append(key)
            elif wstack_key_ok(body):
                kept.append(key)
            else:
                raise RuntimeError('an existing key differs from the reviewed properties: ' + key)
        # What the back-out needs, recorded before the first write: the text the store's policy has
        # now (put back as it was) and the texts this run writes.
        self.install_record = {'wstackInstallId': secrets.token_hex(16), 'storePolicyBefore': before,
            'storePolicyInstalledSHA256': hashlib.sha256(texts['store'].encode()).hexdigest(),
            'policySHA256': {name: hashlib.sha256(texts[name].encode()).hexdigest() for name in WSTACK_POLICY_FILES}}
        self.store_policy_before = before
        self.checkpoint()
        # The claim is the first write, and created only where none is (cas 0): an install that is not
        # backed out, or a failed one not undone, keeps the next one out.
        self.wstack_claim_attempted = True
        status, _ = self.api.call('POST', 'secret/data/' + WSTACK_ACTIVE, {'options': {'cas': 0},
            'data': {'install': self.install_record['wstackInstallId']}}, self.root, accepted=(200, 204, 400))
        if status == 400:
            self.wstack_claim_attempted = False
            raise RuntimeError('another W-Stack install holds the shared objects (not backed out, or a failed one '
                'not undone); refusing')
        self.record.event('wstack-install-claimed')
        for key in missing:
            self.written(self.wstack_keys, key, 'POST', 'transit/keys/' + key, WSTACK_KEY_SPEC)
        for name in WSTACK_POLICY_FILES:
            self.written(self.policies, name, 'PUT', 'sys/policies/acl/' + name, {'policy': texts[name]})
        # Once the verifier's role may exist, its ServiceAccount (if it is there) can log in and sign
        # with the outcome key: from the write's attempt on, that key stays if the run fails.
        self.expose(WSTACK_KEYS[1])
        self.verifier_role_attempted = True
        self.written(self.roles_written, WSTACK_ROLE, 'POST', 'auth/kubernetes/role/' + WSTACK_ROLE, WSTACK_ROLE_SPEC)
        self.store_policy_replaced = True
        self.checkpoint()
        self.api.call('PUT', 'sys/policies/acl/' + STORE_POLICY, {'policy': texts['store']}, self.root)
        self.tokens_attempted = True
        self.checkpoint()
        for role, (policy, _) in WSTACK_TOKENS.items():
            _, response = self.api.call('POST', 'auth/token/create-orphan', {'policies': [policy],
                'ttl': WSTACK_TOKEN_TTL, 'renewable': False, 'display_name': policy, 'no_default_policy': True},
                self.root)
            auth = response['auth']
            self.wstack_tokens[role], self.accessors[role] = auth['client_token'], auth['accessor']
            self.checkpoint()
            if not granted_in_full(auth.get('lease_duration')) or auth.get('renewable') is not False:
                raise RuntimeError('the token was not granted the reviewed lifetime, or is renewable: ' + policy)
        # Before the attempt counts as a success: a failure from here on still undoes everything.
        self.verify_wstack_objects()
        self.verify_wstack()
        if self.check_logins:
            self.check_logins()
        # The Secrets last: once one may have been written a service may have read its token and signed
        # with a key, so a failure from here on keeps the keys this run made (the rest is still undone).
        for key in WSTACK_KEYS:
            self.expose(key)
        for role, (_, secret) in WSTACK_TOKENS.items():
            self.secrets_attempted.append(secret)
            self.checkpoint()
            self.wstack_secret_uids[secret] = self.secrets.create(secret, self.wstack_tokens[role],
                self.install_record['wstackInstallId'])
            self.checkpoint()
        self.secrets.check({secret: self.wstack_tokens[role] for role, (_, secret) in WSTACK_TOKENS.items()})
        self.record.event('wstack-presentation-objects-created', createdKeys=list(self.wstack_keys), keptKeys=kept,
            policies=list(WSTACK_POLICY_FILES), role=WSTACK_ROLE, replacedPolicy=STORE_POLICY,
            secrets=[WALLET_NAMESPACE + '/' + secret for _, secret in WSTACK_TOKENS.values()], ttl=WSTACK_TOKEN_TTL,
            renewable=False)

    def wstack_active(self):
        """The ID of the install that holds the W-Stack's shared objects, or None."""
        status, body = self.api.call('GET', 'secret/data/' + WSTACK_ACTIVE, token=self.root, accepted=(200, 404))
        return ((body.get('data') or {}).get('data') or {}).get('install') if status == 200 else None

    def expose(self, key):
        if key not in self.exposed_keys:
            self.exposed_keys.append(key)
            self.checkpoint()

    def verifier_logins(self):
        """The live logins the verifier's role let in."""
        return self.live_tokens(lambda data: data.get('path') == 'auth/kubernetes/login'
            and (data.get('meta') or {}).get('role') == WSTACK_ROLE)

    def probe_capabilities(self, policy, allowed, denied, accessor=None):
        """What a token of the policy may do, read by the administrator: the token's own when given,
        else a short-lived probe token as a login of the policy's role gets it (with the default
        policy for a Kubernetes auth role), revoked at once."""
        probe = accessor is None
        if probe:
            _, response = self.api.call('POST', 'auth/token/create-orphan', {'policies': [policy], 'ttl': '120s',
                'renewable': False, 'display_name': 'recovery-probe',
                'no_default_policy': policy not in (WSTACK_ROLE, STORE_POLICY)}, self.root)
            accessor = response['auth']['accessor']
            self.accessors['probe:' + policy] = accessor
            self.checkpoint()
        try:
            _, caps = self.api.call('POST', 'sys/capabilities-accessor',
                {'accessor': accessor, 'paths': list(allowed) + denied}, self.root)
        finally:
            if probe:
                self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
                del self.accessors['probe:' + policy]
                self.checkpoint()
        of = lambda path: caps.get(path, caps.get('data', {}).get(path))
        if any(set(of(path) or []) != want for path, want in allowed.items()):
            raise RuntimeError('policy lacks a capability it is meant to give: ' + policy)
        if any(of(path) != ['deny'] for path in denied):
            raise RuntimeError('policy gives a capability outside its review: ' + policy)
        return len(allowed) + len(denied)

    def verify_wstack_objects(self):
        # With the administrator: the keys, texts, role and tokens are what was asked for.
        texts = wstack_policies()
        for key in WSTACK_KEYS:
            _, body = self.api.call('GET', 'transit/keys/' + key, token=self.root)
            if not wstack_key_ok(body):
                raise RuntimeError('a key differs from the reviewed properties: ' + key)
        for name in list(WSTACK_POLICY_FILES) + [STORE_POLICY]:
            _, body = self.api.call('GET', 'sys/policies/acl/' + name, token=self.root)
            if body.get('data', body).get('policy') != texts['store' if name == STORE_POLICY else name]:
                raise RuntimeError('stored policy differs from the reviewed text: ' + name)
        _, body = self.api.call('GET', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root)
        if not role_as_reviewed(body, WSTACK_ROLE_SPEC):
            raise RuntimeError('Kubernetes auth role differs: ' + WSTACK_ROLE)
        for role, (policy, _) in WSTACK_TOKENS.items():
            _, lookup = self.api.call('POST', 'auth/token/lookup-accessor', {'accessor': self.accessors[role]}, self.root)
            data = lookup['data']
            if data.get('policies') != [policy] or not data.get('orphan'):
                raise RuntimeError('unexpected token policy or parent: ' + policy)
            if (data.get('period') or data.get('renewable') is not False or data.get('explicit_max_ttl')
                    or not granted_in_full(data.get('creation_ttl'))):
                raise RuntimeError('unexpected token lifetime, period or renewability: ' + policy)
        by_policy = {policy: self.accessors[role] for role, (policy, _) in WSTACK_TOKENS.items()}
        paths = sum(self.probe_capabilities(policy, allowed, denied, by_policy.get(policy))
            for policy, (allowed, denied) in wstack_capabilities().items())
        self.record.event('wstack-keys-policies-role-and-tokens-verified', capabilityPathsChecked=paths)

    def sign_with(self, token, key):
        # Version 1, which the zone file pins for the status list and the seeded credential.
        _, response = self.api.call('GET', 'transit/keys/' + key, token=token)
        pem = response['data']['keys']['1']['public_key']
        payload = secrets.token_bytes(32)
        _, response = self.api.call('POST', 'transit/sign/' + key,
            {'input': base64.b64encode(payload).decode(), 'key_version': 1}, token)
        signature_verifies(pem, payload, base64.b64decode(response['data']['signature'].split(':', 2)[2]))

    def verify_wstack(self):
        # With the tokens alone, so it also runs once the administrator is gone. Without the default
        # policy a token cannot look itself up: what it may not do is shown by refusals.
        issuer, outcome = WSTACK_KEYS
        payload = {'input': base64.b64encode(secrets.token_bytes(32)).decode()}
        for role in WSTACK_TOKENS:
            token = self.wstack_tokens[role]
            self.sign_with(token, issuer)
            self.api.call('GET', 'auth/token/lookup-self', token=token, accepted=(403,))
            self.api.call('POST', 'transit/sign/' + outcome, payload, token, accepted=(403,))
            self.api.call('POST', WALLET_MOUNTS[0] + '/sign/' + WALLET_KEY, payload, token, accepted=(403,))
        _, body = self.api.call('GET', WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY, token=self.wstack_tokens['seed-credential'])
        if not body.get('data', {}).get('keys'):
            raise RuntimeError("the seed token cannot read the wallet's public key")
        self.api.call('GET', WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY, token=self.wstack_tokens['status-list'],
            accepted=(403,))
        self.api.call('GET', 'secret/data/' + WSTACK_LIST_STATE, token=self.wstack_tokens['seed-credential'],
            accepted=(403,))
        self.record.event('wstack-tokens-sign-and-are-refused-outside-their-policies')

    def wstack_gone(self, state):
        # Read only: the store's text is the recorded one, and the role, the three policies, the
        # install's tokens and its Secrets are gone.
        _, body = self.api.call('GET', 'sys/policies/acl/' + STORE_POLICY, token=self.root)
        if body.get('data', body).get('policy') != state['storePolicyBefore']:
            return False
        for path in ['sys/policies/acl/' + name for name in WSTACK_POLICY_FILES] + ['auth/kubernetes/role/' + WSTACK_ROLE]:
            if self.api.call('GET', path, token=self.root, accepted=(200, 404))[0] != 404:
                return False
        for accessor in state['tokenAccessors'].values():
            status, _ = self.api.call('POST', 'auth/token/lookup-accessor', {'accessor': accessor}, self.root,
                accepted=(200, 400, 403))
            if status == 200:
                return False
        return all(self.secrets.read(secret) is None for _, secret in WSTACK_TOKENS.values())

    def wstack_back_out(self):
        # What one install made, taken away again, tied to it by the Secrets' UIDs and the tokens'
        # accessors its state recorded: the verifier's role closed first and the logins it let in
        # revoked, the store's policy back to the recorded text, the install's two tokens revoked and
        # its Secrets removed, the three policies deleted. The two keys and the list's state stay
        # (WSTACK_LIST_STATE). Everything is checked before the first write; what already went (a
        # back-out run again) is passed over.
        state = self.back_out_state
        problem = back_out_problem(state)
        if problem:
            raise RuntimeError(problem)
        # Only the install that holds the shared objects: another one's state would take its role and
        # policies away, as they read the same. No claim at all is a back-out that finished but for its
        # last steps, when nothing of the install is left; otherwise a refusal.
        active = self.wstack_active()
        if active is None and self.wstack_gone(state):
            self.record.event('wstack-presentation-already-backed-out', restoredPolicy=STORE_POLICY)
            return
        if active != state['wstackInstallId']:
            raise RuntimeError('the W-Stack objects are held by another install, or by none; refusing')
        before = state['storePolicyBefore']
        sha = lambda text: hashlib.sha256((text or '').encode()).hexdigest()
        _, body = self.api.call('GET', 'sys/policies/acl/' + STORE_POLICY, token=self.root)
        live = body.get('data', body).get('policy')
        if live != before and sha(live) != state['storePolicyInstalledSHA256']:
            raise RuntimeError('the store policy is neither the installed text nor the recorded one; refusing')
        policies = []
        for name in WSTACK_POLICY_FILES:
            status, body = self.api.call('GET', 'sys/policies/acl/' + name, token=self.root, accepted=(200, 404))
            if status == 200:
                if sha(body.get('data', body).get('policy')) != state['policySHA256'][name]:
                    raise RuntimeError('a policy differs from the text the install wrote; refusing: ' + name)
                policies.append(name)
        status, body = self.api.call('GET', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root,
            accepted=(200, 404))
        if status == 200 and not role_as_reviewed(body, WSTACK_ROLE_SPEC):
            raise RuntimeError('the role differs from the one the install wrote; refusing: ' + WSTACK_ROLE)
        role_there = status == 200
        # The install's tokens by their accessors; no other token of the two policies may be live.
        recorded = {role: state['tokenAccessors'][role] for role in WSTACK_TOKENS if role in state['tokenAccessors']}
        tokens = []
        for role, (policy, _) in WSTACK_TOKENS.items():
            if role not in recorded:
                continue
            status, lookup = self.api.call('POST', 'auth/token/lookup-accessor', {'accessor': recorded[role]},
                self.root, accepted=(200, 400, 403))
            if status == 200:
                if lookup['data'].get('policies') != [policy]:
                    raise RuntimeError("an accessor the install recorded is not its token's; refusing: " + role)
                tokens.append(recorded[role])
        # Any other token naming one of the three policies, beside the logins of the verifier's role
        # (revoked below), would keep the policy's name and block a new install.
        others = set(self.live_tokens(lambda data: set(WSTACK_POLICY_FILES) & set(data.get('policies') or ())
            and not (data.get('path') == 'auth/kubernetes/login'
                     and (data.get('meta') or {}).get('role') == WSTACK_ROLE))) - set(recorded.values())
        if others:
            raise RuntimeError('a token naming a W-Stack policy that this install did not record is live; refusing: '
                + str(len(others)) + ' token(s)')
        # The install's Secrets: by the UID it recorded or the install's ID they carry (a creation whose
        # answer was lost, a Secret re-created from a copy), as the install's own cleanup takes them.
        # Another object is refused. Each is deleted under the UID and resourceVersion read here.
        remove = []
        for _, secret in WSTACK_TOKENS.values():
            info = self.secrets.read(secret)
            if info is None:
                continue
            if not owned(info, state['wstackSecretUIDs'].get(secret), state['wstackInstallId']):
                raise RuntimeError('a Secret is not the one the install created; refusing: ' + secret)
            remove.append((secret, info['uid'], info['version']))
        # Writes. The verifier's role first, then its logins, listed once no new one can follow.
        if role_there:
            self.api.call('DELETE', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root)
        logins = self.verifier_logins()
        for accessor in logins:
            self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
        self.record.event('wstack-verifier-role-closed', roleRemoved=role_there, revokedLogins=len(logins))
        if live != before:
            self.api.call('PUT', 'sys/policies/acl/' + STORE_POLICY, {'policy': before}, self.root)
        self.record.event('wstack-store-policy-restored', policy=STORE_POLICY, changed=live != before)
        for accessor in tokens:
            self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
        self.record.event('wstack-tokens-revoked', count=len(tokens))
        for secret, uid, version in remove:
            self.secrets.delete(secret, uid, version)
        for name in policies:
            self.api.call('DELETE', 'sys/policies/acl/' + name, token=self.root)
        # Read back.
        _, body = self.api.call('GET', 'sys/policies/acl/' + STORE_POLICY, token=self.root)
        if body.get('data', body).get('policy') != before:
            raise RuntimeError('the store policy was not restored: ' + STORE_POLICY)
        for name in WSTACK_POLICY_FILES:
            self.api.call('GET', 'sys/policies/acl/' + name, token=self.root, accepted=(404,))
        self.api.call('GET', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root, accepted=(404,))
        if self.live_tokens(lambda data: set(WSTACK_POLICY_FILES) & set(data.get('policies') or ())):
            raise RuntimeError("a token naming a W-Stack policy is still valid")
        if any(self.secrets.read(secret) is not None for _, secret in WSTACK_TOKENS.values()):
            raise RuntimeError('a Secret of the install is still there')
        # The claim last, once everything else is read back as gone; checked again, as above.
        if self.wstack_active() != state['wstackInstallId']:
            raise RuntimeError('the W-Stack claim changed during the back-out; it is left')
        self.api.call('DELETE', 'secret/metadata/' + WSTACK_ACTIVE, token=self.root)
        if self.wstack_active() is not None:
            raise RuntimeError('the W-Stack claim is still there')
        self.record.event('wstack-presentation-backed-out', restoredPolicy=STORE_POLICY,
            removed=(['role:' + WSTACK_ROLE] if role_there else []) + ['policy:' + name for name in policies]
                + ['secret:' + secret for secret, _, _ in remove],
            revokedTokens=len(tokens), revokedVerifierLogins=len(logins), keptKeys=list(WSTACK_KEYS),
            keptListState=WSTACK_LIST_STATE)

    def configure_kubernetes_auth(self):
        # The roles name the reviewed policies; they must exist with the reviewed text.
        for role in KUBE_ACCOUNTS:
            _, body = self.api.call('GET', 'sys/policies/acl/ztd-m3-' + role, token=self.root)
            if body.get('data', body).get('policy') != (REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text():
                raise RuntimeError('existing policy differs from the reviewed text: ztd-m3-' + role)
        _, auths = self.api.call('GET', 'sys/auth', token=self.root)
        mount = auths.get('data', auths).get('kubernetes/')
        if mount is None:
            self.api.call('POST', 'sys/auth/kubernetes', {'type': 'kubernetes'}, self.root)
            self.auth_enabled = True
            self.checkpoint()
        elif mount.get('type') != 'kubernetes':
            raise RuntimeError('auth/kubernetes/ exists with another type; refusing')
        else:
            # Before the roles are written: a refusal after it would undo by deleting the live roles.
            self.check_other_kubernetes_roles()
        # Each role as it is before the run writes it: one this run creates is deleted if the run
        # fails, one that exists (it may be in use) is written back as it was.
        before = {}
        for role in KUBE_ACCOUNTS:
            name = 'ztd-m3-' + role
            status, body = self.api.call('GET', 'auth/kubernetes/role/' + name, token=self.root, accepted=(200, 404))
            data = (body or {}).get('data') or {}
            before[name] = role_restorable(data) if status == 200 and data else None
        # The server reviews each login with its own pod's CA and rotating token (auth-delegator).
        self.api.call('POST', 'auth/kubernetes/config', KUBE_CONFIG, self.root)
        for role in KUBE_ACCOUNTS:
            name = 'ztd-m3-' + role
            # By the attempt, before the write: a write whose answer was lost may have happened.
            if before[name] is None:
                self.roles_written.append(name)
            else:
                self.roles_replaced[name] = before[name]
            self.checkpoint()
            self.api.call('POST', 'auth/kubernetes/role/' + name, kube_role(role), self.root)
        self.verify_kubernetes_auth()
        # The real logins before the run counts as a success: a role they refuse is still undone.
        if self.check_logins:
            self.check_logins()
        self.record.event('kubernetes-auth-configured', namespace=KUBE_NAMESPACE,
            roles={'ztd-m3-' + r: KUBE_ACCOUNTS[r] for r in KUBE_ACCOUNTS}, audience=KUBE_AUDIENCE,
            ttlSeconds=KUBE_TTL_SECONDS, newMount=self.auth_enabled)

    def check_other_kubernetes_roles(self):
        """Besides the two, only the verification service's role of the W-Stack mode, as reviewed and
        with its reviewed policy. Returns the role names."""
        _, roles = self.api.call('GET', 'auth/kubernetes/role?list=true', token=self.root, accepted=(200, 404))
        keys = set((roles.get('data') or {}).get('keys') or [])
        if keys - {'ztd-m3-' + r for r in KUBE_ACCOUNTS} - {WSTACK_ROLE}:
            raise RuntimeError('Kubernetes auth holds roles other than the reviewed ones')
        if WSTACK_ROLE in keys:
            _, body = self.api.call('GET', 'auth/kubernetes/role/' + WSTACK_ROLE, token=self.root)
            if not role_as_reviewed(body, WSTACK_ROLE_SPEC):
                raise RuntimeError('Kubernetes auth role differs: ' + WSTACK_ROLE)
            _, body = self.api.call('GET', 'sys/policies/acl/' + WSTACK_ROLE, token=self.root)
            if body.get('data', body).get('policy') != wstack_policies()[WSTACK_ROLE]:
                raise RuntimeError('existing policy differs from the reviewed text: ' + WSTACK_ROLE)
        return keys

    def verify_kubernetes_auth(self):
        _, config = self.api.call('GET', 'auth/kubernetes/config', token=self.root)
        if config['data'].get('kubernetes_host') != KUBE_CONFIG['kubernetes_host']:
            raise RuntimeError('Kubernetes auth configuration differs')
        keys = self.check_other_kubernetes_roles()
        if not {'ztd-m3-' + r for r in KUBE_ACCOUNTS} <= keys:
            raise RuntimeError('Kubernetes auth holds roles other than the reviewed ones')
        for role in KUBE_ACCOUNTS:
            _, body = self.api.call('GET', 'auth/kubernetes/role/ztd-m3-' + role, token=self.root)
            if not role_as_reviewed(body, kube_role(role)):
                raise RuntimeError('Kubernetes auth role differs: ztd-m3-' + role)

    def verify(self):
        fingerprints = []
        for role, key in ROLES.items():
            token = self.tokens[role]
            _, lookup = self.api.call('GET', 'auth/token/lookup-self', token=token)
            data = lookup['data']
            if set(data['policies']) != {'default', 'ztd-m3-' + role} or not data.get('orphan'):
                raise RuntimeError('unexpected workload token policy or parent')
            _, response = self.api.call('GET', 'transit/keys/' + key, token=token)
            data = response['data']
            if data['type'] != 'ecdsa-p256' or data['latest_version'] != 1 or data['exportable'] or data['allow_plaintext_backup']:
                raise RuntimeError('unexpected signing-key metadata')
            pem = data['keys']['1']['public_key']
            fingerprints.append(hashlib.sha256(pem.encode()).hexdigest())
            payload = secrets.token_bytes(32)
            _, response = self.api.call('POST', 'transit/sign/' + key,
                {'input': base64.b64encode(payload).decode(), 'key_version': 1}, token)
            signature_verifies(pem, payload, base64.b64decode(response['data']['signature'].split(':', 2)[2]))
            other = next(v for v in ROLES.values() if v != key)
            denied = ['transit/sign/' + other, 'transit/keys/' + other,
                'sys/policies/acl/ztd-m3-' + role, 'auth/token/create',
                'transit/keys/unauthorized-key', 'secret/data/other-project/probe']
            _, caps = self.api.call('POST', 'sys/capabilities-self', {'paths': denied}, token)
            if any(caps.get(path, caps.get('data', {}).get(path)) != ['deny'] for path in denied):
                raise RuntimeError('scoped token has unexpected capabilities')
            self.api.call('POST', 'transit/sign/' + other,
                {'input': base64.b64encode(payload).decode()}, token, accepted=(403,))
        if len(set(fingerprints)) != 2:
            raise RuntimeError('signing key material overlaps')
        probe = PREFIX + '/recovery-probe-' + uuid.uuid4().hex
        value = secrets.token_hex(16)
        token = self.tokens['token-store']
        created = False
        try:
            self.api.call('POST', 'secret/data/' + probe, {'options': {'cas': 0}, 'data': {'value': value}}, token)
            created = True
            _, response = self.api.call('GET', 'secret/data/' + probe, token=token)
            if response['data']['data']['value'] != value:
                raise RuntimeError('scoped KV round-trip differed')
            self.api.call('POST', 'secret/data/' + probe,
                {'options': {'cas': 0}, 'data': {'value': value}}, token, accepted=(400, 403))
            self.api.call('GET', 'secret/data/' + probe, token=self.tokens['connector'], accepted=(403,))
        finally:
            if created:
                self.api.call('DELETE', 'secret/metadata/' + probe, token=token)
        self.record.event('scoped-keys-signatures-isolation-and-cas-verified')

    def cleanup(self):
        failures = []
        if self.root:
            if not self.success and self.store_policy_replaced:
                # First, so the store holds no more than its reviewed rights for the shortest time.
                try:
                    self.api.call('PUT', 'sys/policies/acl/' + STORE_POLICY, {'policy': self.store_policy_before}, self.root)
                    _, body = self.api.call('GET', 'sys/policies/acl/' + STORE_POLICY, token=self.root)
                    if body.get('data', body).get('policy') != self.store_policy_before:
                        raise RuntimeError('the store policy did not read back as recorded')
                    self.store_policy_replaced = False
                    self.record.event('store-policy-restored', policy=STORE_POLICY)
                except Exception:
                    failures.append('store-policy-restore:' + STORE_POLICY)
            if not self.success and self.secrets_attempted:
                for secret in list(self.secrets_attempted):
                    try:
                        # This run's own, by the UID it was made with or the install's ID; a Secret of
                        # that name made by another (this run's create was refused) stays.
                        info = self.secrets.read(secret)
                        if info and owned(info, self.wstack_secret_uids.get(secret),
                                          self.install_record['wstackInstallId']):
                            self.secrets.delete(secret, info['uid'], info['version'])
                        elif info:
                            self.record.event('secret-of-another-owner-left', secret=WALLET_NAMESPACE + '/' + secret)
                        self.secrets_attempted.remove(secret)
                        self.wstack_secret_uids.pop(secret, None)
                    except Exception:
                        failures.append('secret-removal:' + secret)
            if not self.success and self.kube_auth:
                # Only what this run created goes; a role it found is written back as it was and
                # read back so.
                for name in list(self.roles_written):
                    try:
                        self.api.call('DELETE', 'auth/kubernetes/role/' + name, token=self.root)
                        self.roles_written.remove(name)
                    except Exception:
                        failures.append('role-removal:' + name)
                def role_now(name):
                    _, body = self.api.call('GET', 'auth/kubernetes/role/' + name, token=self.root)
                    return role_restorable((body or {}).get('data') or {})

                def holds(current, data):
                    return all(current.get(k) == v for k, v in data.items())
                for name, data in list(self.roles_replaced.items()):
                    try:
                        current = role_now(name)
                        if not holds(current, data):
                            # Only over this run's own write: a role someone changed since stays theirs.
                            if not holds(current, kube_role(name[len('ztd-m3-'):])):
                                raise RuntimeError('the role changed since the run wrote it')
                            self.api.call('POST', 'auth/kubernetes/role/' + name, data, self.root)
                            if not holds(role_now(name), data):
                                raise RuntimeError('the role did not read back as it was')
                        del self.roles_replaced[name]
                        self.record.event('kubernetes-role-restored', role=name)
                    except Exception:
                        failures.append('role-restore:' + name)
                if self.auth_enabled:
                    try:
                        self.api.call('DELETE', 'sys/auth/kubernetes', token=self.root)
                    except Exception:
                        failures.append('auth-method-removal')
            if not self.success and self.store_attempted:
                try:
                    self.unstore()
                    self.store_attempted = self.stored = False
                except Exception:
                    failures.append('wallet-secret-removal')
            if not self.success:
                # Each list shrinks as its entries are undone, so the residual-state file and a
                # second call (after a lost connection) carry only what is still there.
                undone = []
                for role, accessor in list(self.accessors.items()):
                    if role == 'temporary-root':
                        continue
                    try:
                        self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
                        (self.private / (role + '-openbao-token')).unlink(missing_ok=True)
                        del self.accessors[role]
                        undone.append('token:' + role)
                    except Exception:
                        failures.append('workload-token-revocation:' + role)
                for name in list(self.policies):
                    try:
                        self.api.call('DELETE', 'sys/policies/acl/' + name, token=self.root)
                        self.policies.remove(name)
                        undone.append('policy:' + name)
                    except Exception:
                        failures.append('policy-removal:' + name)
                # A key of the default mode this attempt created goes while no token was asked for
                # its role, so a new attempt finds its name free; once one was, the token may have
                # signed with it, and the key stays, reported, as the W-Stack mode keeps its keys.
                for role, key in ROLES.items():
                    if key not in self.created_keys:
                        continue
                    if role in self.token_roles_attempted:
                        self.created_keys.remove(key)
                        self.created_keys_kept.append(key)
                        self.record.event('key-kept-after-token', key=key)
                        continue
                    try:
                        status, _ = self.api.call('GET', 'transit/keys/' + key, token=self.root, accepted=(200, 404))
                        if status == 200:
                            self.api.call('POST', 'transit/keys/' + key + '/config', {'deletion_allowed': True}, self.root)
                            self.api.call('DELETE', 'transit/keys/' + key, token=self.root)
                        self.created_keys.remove(key)
                        undone.append('key:' + key)
                    except Exception:
                        failures.append('key-removal:' + key)
                if self.wstack:
                    for name in list(self.roles_written):
                        try:
                            self.api.call('DELETE', 'auth/kubernetes/role/' + name, token=self.root)
                            self.roles_written.remove(name)
                            undone.append('role:' + name)
                        except Exception:
                            failures.append('role-removal:' + name)
                    if self.verifier_role_attempted:
                        # Logins the role let in while it was there: they would hold the verifier's
                        # policy name and block a new install for up to their ttl.
                        try:
                            for accessor in self.verifier_logins():
                                self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
                                undone.append('token:verifier-login')
                            # Swept again on a later call while the role may still let one in.
                            if WSTACK_ROLE not in self.roles_written:
                                self.verifier_role_attempted = False
                        except Exception:
                            failures.append('verifier-login-revocation')
                if self.tokens_attempted:
                    # A token whose creation answered nothing is not in the accessors: found by its policy.
                    try:
                        for accessor in self.wstack_tokens_live():
                            self.api.call('POST', 'auth/token/revoke-accessor', {'accessor': accessor}, self.root)
                            undone.append('token:unrecorded')
                        self.tokens_attempted = False
                    except Exception:
                        failures.append('token-sweep')
                # A key this attempt created stays once something outside the run may have signed with
                # it (the outcome key from the verifier role's write on, both from the first Secret's),
                # as an install's keys do, and a later install keeps it. Otherwise it has signed nothing
                # a service holds and goes. A key that existed before is never in this list.
                kept = [key for key in self.wstack_keys if key in self.exposed_keys]
                if kept:
                    self.wstack_keys_kept += kept
                    self.wstack_keys = [key for key in self.wstack_keys if key not in kept]
                    self.record.event('wstack-keys-kept-after-exposure', keys=kept)
                for key in list(self.wstack_keys):
                    try:
                        status, _ = self.api.call('GET', 'transit/keys/' + key, token=self.root, accepted=(200, 404))
                        if status == 200:
                            self.api.call('POST', 'transit/keys/' + key + '/config', {'deletion_allowed': True}, self.root)
                            self.api.call('DELETE', 'transit/keys/' + key, token=self.root)
                        self.wstack_keys.remove(key)
                        undone.append('key:' + key)
                    except Exception:
                        failures.append('key-removal:' + key)
                # The claim goes last, once everything else of the attempt went: what is left keeps it,
                # for this attempt's back-out.
                if self.wstack_claim_attempted and not failures:
                    try:
                        if self.wstack_active() == self.install_record['wstackInstallId']:
                            self.api.call('DELETE', 'secret/metadata/' + WSTACK_ACTIVE, token=self.root)
                            undone.append('claim')
                        self.wstack_claim_attempted = False
                    except Exception:
                        failures.append('claim-release')
                # Engines this attempt created hold no key yet: the wallet creates its keys later.
                # One that does hold a key is in use and stays, reported.
                for mount in list(self.created_mounts):
                    try:
                        _, listing = self.api.call('GET', mount + '/keys?list=true', token=self.root, accepted=(200, 404))
                        if listing.get('data', {}).get('keys'):
                            failures.append('engine-removal:' + mount + ':holds-keys')
                            continue
                        self.api.call('DELETE', 'sys/mounts/' + mount, token=self.root)
                        self.created_mounts.remove(mount)
                        undone.append('engine:' + mount)
                    except Exception:
                        failures.append('engine-removal:' + mount)
                if undone:
                    self.record.event('failed-attempt-undone', removed=undone)
            try:
                self.api.call('POST', 'auth/token/revoke-self', token=self.root)
                self.api.call('GET', 'auth/token/lookup-self', token=self.root, accepted=(403,))
                self.root = None
                # It was live until its own revocation: the generated token, and gone.
                self.root_unaccounted = False
                self.record.event('temporary-administrator-revoked-and-refused')
            except Exception:
                failures.append('temporary-administrator-revocation')
                if self.root_unaccounted:
                    # The decoded value was never proven the generated token: that one may be live.
                    self.record.event('root-token-may-be-unrevoked',
                        action='find and revoke it by hand: docs/secrets.md, "A root token the run did not receive"')
                    failures.append('root-token-may-be-unrevoked')
        elif self.nonce:
            try:
                _, state = self.api.call('GET', 'sys/generate-root/attempt')
                if state.get('started') and state.get('nonce') == self.nonce:
                    # Still started: the share did not complete it, so no token was generated.
                    self.api.call('DELETE', 'sys/generate-root/attempt')
                    self.root_unaccounted = False
                    self.record.event('owned-generation-attempt-cancelled')
            except Exception:
                failures.append('generation-attempt-cleanup')
            if self.root_unaccounted:
                # The share was submitted and the attempt is no longer this run's started one: a root
                # token may exist that the run never received. It cannot be revoked from here.
                self.record.event('root-token-may-be-unrevoked',
                    action='find and revoke it by hand: docs/secrets.md, "A root token the run did not receive"')
                failures.append('root-token-may-be-unrevoked')
        try:
            self.checkpoint()
        except Exception:
            failures.append('residual-state-file')
        if failures:
            self.record.event('cleanup-failed', operations=failures)
            raise RuntimeError('administrator cleanup incomplete')


class MemorySecrets:
    """The self-test's stand-in for the two Secrets; fail_on names one whose write fails after it
    happened, as a write that times out may; failed_deletes makes that many deletes fail."""
    def __init__(self):
        self.tokens, self.objects, self.fail_on, self.failed_deletes, self.count = {}, {}, None, 0, 0

    def create(self, name, token, install):
        if name in self.tokens:
            raise RuntimeError('refusing pre-existing Secret: ' + name)
        self.count += 1
        self.tokens[name] = token
        self.objects[name] = {'uid': 'uid-' + str(self.count), 'install': install, 'version': str(self.count)}
        if name == self.fail_on:
            raise RuntimeError('injected store failure')
        return self.objects[name]['uid']

    def read(self, name):
        return dict(self.objects[name]) if name in self.objects else None

    def delete(self, name, uid, version):
        if self.failed_deletes:
            self.failed_deletes -= 1
            raise RuntimeError('injected delete failure')
        found = self.objects.get(name)
        if not found or (found['uid'], found['version']) != (uid, version):
            raise RuntimeError('precondition failed: ' + name)
        del self.tokens[name], self.objects[name]

    def check(self, tokens):
        if any(self.tokens.get(name) != token for name, token in tokens.items()):
            raise RuntimeError('a Secret does not hold the issued token')


def self_test(args, record):
    name = 'ztd-recovery-test-' + uuid.uuid4().hex[:10]
    with tempfile.TemporaryDirectory(prefix='ztd-recovery-') as directory:
        temp = Path(directory)
        config = temp / 'config.hcl'
        original = 'listener "tcp" {\n address = "0.0.0.0:8200"\n tls_disable = true\n}\nstorage "file" { path = "/tmp/ztd-data" }\n'
        enabled = original.replace('listener "tcp" {', 'listener "tcp" {\n disable_unauthed_generate_root_endpoints = false')
        private_write(config, original)
        # What a pod's ServiceAccount mount gives the server: a CA and a token (both throwaway),
        # which the Kubernetes auth method reads when it is configured without them.
        sa = temp / 'sa'
        sa.mkdir()
        run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
             '-subj', '/CN=self-test-ca', '-days', '1', '-keyout', str(sa / 'ca.key'), '-out', str(sa / 'ca.crt')])
        (sa / 'token').write_text('self-test-not-a-token')
        (sa / 'namespace').write_text('ztd-mgmt')
        for f in sa.iterdir():
            os.chmod(f, 0o644)
        started = False
        try:
            run(['docker', 'run', '-d', '--name', name, '--platform', 'linux/amd64', '--user', '0',
                 '--entrypoint', 'bao', '-p', '127.0.0.1::8200', '-v', str(temp) + ':/config:ro',
                 '-v', str(sa) + ':/var/run/secrets/kubernetes.io/serviceaccount:ro',
                 IMAGE, 'server', '-config=/config/config.hcl'])
            started = True
            record.event('local-test-server-started')
            mapped = run(['docker', 'port', name, '8200/tcp']).strip()
            api = API('http://' + mapped)
            api.wait()
            record.event('local-test-api-ready')
            _, init = api.call('POST', 'sys/init', {'secret_shares': 1, 'secret_threshold': 1})
            share, root = init['keys'][0], init['root_token']
            api.unseal(share)
            api.call('POST', 'sys/mounts/secret', {'type': 'kv', 'options': {'version': '2'}}, root)
            api.call('POST', 'sys/mounts/transit', {'type': 'transit'}, root)
            api.call('POST', 'auth/token/revoke-self', token=root)
            root = None
            api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
            private_write(config, enabled)
            run(['docker', 'restart', name])
            api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
            api.unseal(share)
            provision = Provision(api, share, temp / 'credentials', record)
            try:
                provision.create()
            finally:
                provision.cleanup()
                private_write(config, original)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
            api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
            provision.verify()
            record.event('exact-image-recovery-and-restoration-test-passed', image=IMAGE)
            # Second pass: reissue tokens only, reusing the keys and policies created above.
            private_write(config, enabled)
            run(['docker', 'restart', name])
            api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
            api.unseal(share)
            reissue = Provision(api, share, temp / 'reissued', record, tokens_only=True)
            try:
                reissue.create()
            finally:
                reissue.cleanup()
                private_write(config, original)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
            if reissue.created_keys or reissue.policies or reissue.tokens == provision.tokens:
                raise RuntimeError('tokens-only reissue changed keys/policies or reused tokens')
            reissue.verify()
            record.event('exact-image-tokens-only-reissue-test-passed', image=IMAGE)
            # Third pass: configure Kubernetes auth with a temporary administrator, twice (a rerun
            # keeps the method and rewrites the same two roles), then check the administrator is
            # gone. A container has no API server, so no login is tried here; the run on the zone
            # logs in with real ServiceAccount tokens.
            for attempt in (1, 2):
                private_write(config, enabled)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
                kube = Provision(api, share, temp / ('kube-' + str(attempt)), record, kube_auth=True)
                try:
                    kube.create()
                finally:
                    kube.cleanup()
                    private_write(config, original)
                    run(['docker', 'restart', name])
                    api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                    api.unseal(share)
                if kube.tokens or kube.created_keys or kube.policies or kube.auth_enabled != (attempt == 1):
                    raise RuntimeError('Kubernetes auth action issued tokens, changed keys or policies, or re-enabled the method')
                api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
                if kube.root is not None:
                    raise RuntimeError('temporary administrator not revoked')
            # A rerun whose final check fails after it wrote over the two live roles: its undo
            # writes them back as the server read them, and deletes neither.
            class FailingCheck:
                def __init__(self, inner):
                    self.inner, self.roles = inner, {}
                def call(self, method, path, data=None, token=None, accepted=(200, 204)):
                    if method == 'GET' and path == 'auth/kubernetes/config':
                        raise RuntimeError('injected failure of the final check')
                    status, body = self.inner.call(method, path, data, token, accepted)
                    if method == 'GET' and path.startswith('auth/kubernetes/role/ztd-m3-') and path not in self.roles:
                        self.roles[path] = (body or {}).get('data')
                    return status, body
            private_write(config, enabled)
            run(['docker', 'restart', name])
            api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
            api.unseal(share)

            def administered(step, action):
                # A temporary administrator, as the run takes one, for the self-test's own reads and writes.
                admin = Provision(api, share, temp / step, record)
                admin.generate()
                try:
                    return action(admin.root)
                finally:
                    api.call('POST', 'auth/token/revoke-self', token=admin.root)
            # The live roles hold other values than the run writes: a longer ttl, and no audience.
            live = {'ztd-m3-connector': dict(kube_role('connector'), token_ttl=7200, token_max_ttl=7200),
                'ztd-m3-token-store': dict(kube_role('token-store'), audience='')}
            administered('kube-live', lambda root: [api.call('POST', 'auth/kubernetes/role/' + n, body, root)
                for n, body in live.items()])
            failing = FailingCheck(api)
            kube = Provision(failing, share, temp / 'kube-failed', record, kube_auth=True)
            stopped = False
            try:
                kube.create()
            except RuntimeError as error:
                if 'injected failure' not in str(error):
                    raise
                stopped = True
            finally:
                # The undo reads each role back after writing it, and fails unless it is as it was.
                try:
                    kube.cleanup()
                finally:
                    private_write(config, original)
                    run(['docker', 'restart', name])
                    api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                    api.unseal(share)
            restored = [e['role'] for e in record.data['events'] if e['step'] == 'kubernetes-role-restored']
            if not stopped or kube.roles_written or kube.roles_replaced or kube.root is not None \
                    or sorted(restored[-len(KUBE_ACCOUNTS):]) != sorted('ztd-m3-' + r for r in KUBE_ACCOUNTS) \
                    or len(failing.roles) != len(KUBE_ACCOUNTS):
                raise RuntimeError('the failed rerun did not write both live roles back as they were')
            private_write(config, enabled)
            run(['docker', 'restart', name])
            api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
            api.unseal(share)
            try:
                def compare_and_reset(root):
                    for n, body in live.items():
                        _, read = api.call('GET', 'auth/kubernetes/role/' + n, token=root)
                        now_body = role_restorable(read.get('data') or {})
                        if any(now_body.get(k) != v for k, v in body.items()):
                            raise RuntimeError('a live role is not as it was before the failed rerun: ' + n)
                    # The reviewed roles again, for the modes after this one.
                    for role in KUBE_ACCOUNTS:
                        api.call('POST', 'auth/kubernetes/role/ztd-m3-' + role, kube_role(role), root)
                administered('kube-compare', compare_and_reset)
            finally:
                private_write(config, original)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
            record.event('exact-image-kubernetes-role-restore-verified')
            reissue.verify()
            record.event('exact-image-kubernetes-auth-test-passed', image=IMAGE)
            # Fourth pass: the wallet's service token with a temporary administrator. The Secret is
            # stood in for by memory. Attempt 0 fails at the store and must undo its engines, policy
            # and token on the real server, or attempt 1 would refuse their names; attempt 2 must
            # refuse the names attempt 1 took and leave them, and the first token must still work
            # once the endpoint is closed again.
            kept = {}
            def keep(token, digest):
                kept.update(token=token, digest=digest)
            def lose(token, digest):
                raise RuntimeError('injected store failure')
            wallets = []
            for attempt in (0, 1, 2):
                private_write(config, enabled)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
                wallet = Provision(api, share, temp / ('wallet-' + str(attempt)), record, wallet=True,
                    store=keep if attempt else lose, unstore=kept.clear)
                refused = False
                try:
                    wallet.create()
                except RuntimeError as error:
                    refused = attempt == 2 and 'refusing pre-existing' in str(error)
                    if not refused and not (attempt == 0 and 'injected store failure' in str(error)):
                        raise
                finally:
                    wallet.cleanup()
                    private_write(config, original)
                    run(['docker', 'restart', name])
                    api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                    api.unseal(share)
                if refused != (attempt == 2) or wallet.root is not None or wallet.success != (attempt == 1):
                    raise RuntimeError('wallet attempt ' + str(attempt) + ' did not end as expected')
                api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
                wallets.append(wallet)
            undone, first, second = wallets
            if undone.created_mounts or undone.policies or 'ocm-wallet' in undone.accessors or not undone.wallet_token:
                raise RuntimeError('the failed wallet attempt was not undone')
            api.call('GET', 'auth/token/lookup-self', token=undone.wallet_token, accepted=(403,))
            if second.created_mounts or second.policies or second.wallet_token or second.stored:
                raise RuntimeError('the refused wallet attempt changed something')
            if kept.get('token') != first.wallet_token or kept.get('digest') != wallet_policy_hash():
                raise RuntimeError('the stored token or policy hash is not what was issued')
            if list((temp / 'wallet-1').glob('*-openbao-token')):
                raise RuntimeError('the wallet token was written to a file')
            first.verify_wallet()
            reissue.verify()
            record.event('exact-image-wallet-service-token-test-passed', image=IMAGE)
            # Fifth pass: the W-Stack presentation. The wallet's key is made with the wallet's own
            # token, as the wallet does; the two Secrets are stood in for by memory. The store tokens
            # the first two passes wrote to files are still live: the install is refused until they
            # are revoked. Attempt 0a fails before its Secrets and must put the store's policy back
            # and take away all it made but the outcome key (its role was written); attempt 0b fails
            # at the second Secret and undoes the same but keeps the issuer key it made anew; attempt
            # 1 makes the rest on those keys; the tokens-only reissue then refuses (the store's policy
            # is no longer the M3 text); attempt 2 is refused (the same check comes before the other
            # names'); the back-out puts the recorded policy back and keeps the keys; attempt 3 makes
            # it again on them; a back-out from attempt 1's state is refused (its tokens are not
            # attempt 3's) and one from attempt 3's takes it away. A last tokens-only reissue shows
            # the store's M3 text back. The store's rights with the
            # new text are read in attempts 1 and 3, by the administrator.
            api.call('POST', WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY, {'type': 'ecdsa-p256'}, first.wallet_token)
            store = MemorySecrets()
            def cycle(provision, expect=None):
                private_write(config, enabled)
                run(['docker', 'restart', name])
                api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                api.unseal(share)
                ended = None
                try:
                    provision.create()
                except RuntimeError as error:
                    if not expect or expect not in str(error):
                        raise
                    ended = str(error)
                finally:
                    provision.cleanup()
                    private_write(config, original)
                    run(['docker', 'restart', name])
                    api.address = 'http://' + run(['docker', 'port', name, '8200/tcp']).strip()
                    api.unseal(share)
                if bool(expect) != (ended is not None):
                    raise RuntimeError('an attempt did not end as expected: ' + str(expect))
                api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
                if provision.root is not None:
                    raise RuntimeError('temporary administrator not revoked')
            def wstack(label):
                return Provision(api, share, temp / label, record, wstack=True, secrets=store)
            def back_out(label, installed):
                state = json.loads((temp / installed / 'revocation.json').read_text())
                return Provision(api, share, temp / label, record, back_out=state, secrets=store)
            cycle(wstack('wstack-held'), "a token of the store's policy other than a login of its role")
            for token in (provision.tokens['token-store'], reissue.tokens['token-store']):
                api.call('POST', 'auth/token/revoke-self', token=token)
            def failed_login():
                raise RuntimeError('injected login failure')
            early = Provision(api, share, temp / 'wstack-0a', record, wstack=True, secrets=store,
                check_logins=failed_login)
            cycle(early, 'injected login failure')
            # The outcome key stays from the verifier role's write on; the issuer's key goes.
            if store.tokens or early.policies or early.wstack_keys or early.store_policy_replaced:
                raise RuntimeError('the W-Stack attempt that failed before its Secrets was not undone')
            if early.wstack_keys_kept != [WSTACK_KEYS[1]]:
                raise RuntimeError('the outcome key was not kept or the issuer key was not deleted')
            undone = wstack('wstack-0b')
            store.fail_on = WSTACK_TOKENS['seed-credential'][1]
            cycle(undone, 'injected store failure')
            store.fail_on = None
            # The issuer's key is made anew (attempt 0a deleted it) and stays: a Secret was written.
            if store.tokens or undone.policies or undone.wstack_keys or undone.secrets_attempted or undone.store_policy_replaced:
                raise RuntimeError('the failed W-Stack attempt was not undone')
            if undone.wstack_keys_kept != [WSTACK_KEYS[0]]:
                raise RuntimeError('the issuer key of an attempt that wrote a Secret was not made anew and kept')
            installed = wstack('wstack-1')
            cycle(installed)
            if installed.wstack_keys or set(store.tokens) != {s for _, s in WSTACK_TOKENS.values()}:
                raise RuntimeError('the W-Stack attempt made the kept keys anew or did not fill both Secrets')
            refused = Provision(api, share, temp / 'tokens-only-while-installed', record, tokens_only=True)
            cycle(refused, 'existing policy differs from the reviewed text: sys/policies/acl/' + STORE_POLICY)
            again = wstack('wstack-2')
            cycle(again, 'the store policy is not the reviewed M3 text')
            if refused.tokens or again.policies or again.wstack_keys or again.store_policy_replaced or again.wstack_tokens:
                raise RuntimeError('a refused attempt changed something')
            installed.verify_wstack()
            if list(temp.glob('wstack-*/*-openbao-token')):
                raise RuntimeError('a W-Stack token was written to a file')
            cycle(back_out('wstack-back-out-1', 'wstack-1'))
            if store.tokens:
                raise RuntimeError('the back-out left a Secret')
            for token in installed.wstack_tokens.values():
                api.call('GET', 'transit/keys/' + WSTACK_KEYS[0], token=token, accepted=(403,))
            reinstalled = wstack('wstack-3')
            cycle(reinstalled)
            if reinstalled.wstack_keys or reinstalled.wstack_keys_kept:
                raise RuntimeError('the keys that stayed were made anew')
            cycle(back_out('wstack-back-out-stale', 'wstack-1'), 'held by another install')
            if set(store.tokens) != {s for _, s in WSTACK_TOKENS.values()}:
                raise RuntimeError("a back-out from another install's state changed something")
            cycle(back_out('wstack-back-out-3', 'wstack-3'))
            if store.tokens:
                raise RuntimeError('the back-out left a Secret')
            for token in reinstalled.wstack_tokens.values():
                api.call('GET', 'transit/keys/' + WSTACK_KEYS[0], token=token, accepted=(403,))
            final = Provision(api, share, temp / 'tokens-only-after-back-out', record, tokens_only=True)
            cycle(final)
            final.verify()
            first.verify_wallet()
            record.event('exact-image-wstack-presentation-test-passed', image=IMAGE)
        finally:
            if started:
                run(['docker', 'rm', '-f', '-v', name])


class Cluster:
    back_out = None  # the install state a W-Stack back-out reads, else None

    def __init__(self, args, record):
        self.args, self.record = args, record
        self.base = [str(args.kubectl), '--kubeconfig', str(args.kubeconfig), '--request-timeout=20s']
        self.forward = None
        self.api = None
        self.share = None
        self.verify_token = None
        self.modified = False
        self.restart_attempted = False
        self.plan = json.loads((args.plan / 'manifest.json').read_text())
        self.provision = None
        self.wallet_secret_uid = None

    def get(self, kind, name, namespace='ztd-mgmt'):
        return json.loads(run(self.base + ['get', kind, name, '-n', namespace, '-o', 'json']))

    def preflight(self):
        ns = json.loads(run(self.base + ['get', 'namespace', 'kube-system', '-o', 'json']))
        if ns['metadata']['uid'] != UID or self.plan['clusterUID'] != UID:
            raise RuntimeError('cluster identity mismatch')
        for name, expected in self.plan['patchFiles'].items():
            if hashlib.sha256((self.args.plan / name).read_bytes()).hexdigest() != expected:
                raise RuntimeError('reviewed patch changed')
        cm = self.get('configmap', 'ztd-openbao-config')
        enable = json.loads((self.args.plan / 'enable.patch.json').read_text())
        # The restore goes by the manifest's two hashes: they must be those of the patch's own texts,
        # or a manifest that differs from its patches would leave the temporary setting in place.
        sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
        if sha(enable[2]['value']) != self.plan['beforeSHA256'] or sha(enable[3]['value']) != self.plan['temporarySHA256']:
            raise RuntimeError('plan manifest does not match its patches')
        if cm['metadata']['uid'] != enable[0]['value'] or cm['metadata']['resourceVersion'] != enable[1]['value'] or cm['data'][self.plan['field']] != enable[2]['value']:
            raise RuntimeError('reviewed configuration drifted')
        if getattr(self.args, 'wallet_service_token', False):
            # Read the reviewed policy now, before anything is changed.
            self.record.event('wallet-policy-read', policySha256=wallet_policy_hash())
        sts = self.get('statefulset', 'ztd-openbao')
        if sts['spec'].get('replicas') != 1 or sts['status'].get('readyReplicas') != 1:
            raise RuntimeError('expected one healthy OpenBao replica')
        if sts['metadata'].get('annotations', {}).get('argocd.argoproj.io/tracking-id'):
            raise RuntimeError('OpenBao now has Argo ownership')
        self.sts_uid = sts['metadata']['uid']
        secret = self.get('secret', 'ztd-openbao-bootstrap')
        if base64.b64decode(secret['data']['state']).decode() != 'configured' or 'root-token' in secret['data']:
            raise RuntimeError('unexpected bootstrap state')
        self.share = base64.b64decode(secret['data']['unseal-key']).decode()
        self.verify_token = base64.b64decode(secret['data']['verify-token']).decode()
        self.connect()
        state = self.api.wait()
        if (state.get('version'), state.get('t'), state.get('n'), state.get('sealed')) != ('2.5.4', 1, 1, False):
            raise RuntimeError('OpenBao version, threshold or readiness changed')
        self.api.call('GET', 'auth/token/lookup-self', token=self.verify_token)
        _, fixture = self.api.call('GET', 'secret/data/ztd-fixture/canary', token=self.verify_token)
        self.fixture_hash = hashlib.sha256(json.dumps(fixture['data'], sort_keys=True).encode()).hexdigest()
        if getattr(self.args, 'wallet_service_token', False):
            found = run(self.base + ['get', 'secret', WALLET_SECRET, '-n', WALLET_NAMESPACE, '--ignore-not-found', '-o', 'name'])
            if found.strip():
                raise RuntimeError('refusing pre-existing Secret: ' + WALLET_SECRET)
        if getattr(self.args, 'wstack_presentation', False):
            self.record.event('wstack-policies-read', policySha256={name: hashlib.sha256(text.encode()).hexdigest()
                for name, text in sorted(wstack_policies().items())})
            for _, secret in WSTACK_TOKENS.values():
                if self.secret_info(secret) is not None:
                    raise RuntimeError('refusing pre-existing Secret: ' + secret)
        if getattr(self.args, 'wstack_back_out', False):
            raw = self.args.install_state.read_bytes()
            self.back_out = json.loads(raw)
            problem = back_out_problem(self.back_out)
            if problem:
                raise RuntimeError(problem)
            self.record.event('wstack-install-state-read', sha256=hashlib.sha256(raw).hexdigest())
        self.record.event('zone-b-identity-configuration-and-health-verified')

    def disconnect(self):
        if self.forward:
            self.forward.terminate()
            try:
                self.forward.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.forward.kill()
                self.forward.wait()
            self.forward = None

    def connect(self):
        self.disconnect()
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        self.forward = subprocess.Popen(self.base + ['-n', 'ztd-mgmt', 'port-forward',
            '--address=127.0.0.1', 'pod/ztd-openbao-0', str(port) + ':8200'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.api = API('http://127.0.0.1:' + str(port))
        self.api.wait()
        if self.provision:
            self.provision.api = self.api

    def restart(self):
        self.restart_attempted = True
        pod = self.get('pod', 'ztd-openbao-0')
        if not any(x['uid'] == self.sts_uid for x in pod['metadata'].get('ownerReferences', [])):
            raise RuntimeError('pod is not owned by the expected StatefulSet')
        old_uid = pod['metadata']['uid']
        self.disconnect()
        # Delete only the recorded Pod UID; its unchanged StatefulSet recreates it.
        options = {'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': old_uid}}
        run(self.base + ['delete', '--raw', '/api/v1/namespaces/ztd-mgmt/pods/ztd-openbao-0', '-f', '-'], json.dumps(options))
        self.record.event('owned-openbao-pod-restart-requested')
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                pod = self.get('pod', 'ztd-openbao-0')
                if pod['metadata']['uid'] != old_uid and pod['status'].get('phase') == 'Running':
                    break
            except RuntimeError:
                pass
            time.sleep(2)
        else:
            raise RuntimeError('replacement OpenBao pod did not start')
        self.connect()
        self.api.unseal(self.share)
        run(self.base + ['wait', '-n', 'ztd-mgmt', '--for=condition=Ready', 'pod/ztd-openbao-0', '--timeout=120s'])
        self.record.event('replacement-openbao-pod-unsealed-and-ready')

    def store_wallet(self, token, digest):
        # The Secret the chart's bootstrap would create, with its labels and keys. `create` refuses a
        # Secret that exists; the manifest goes over stdin and nothing of it is printed.
        manifest = {'apiVersion': 'v1', 'kind': 'Secret', 'type': 'Opaque',
            'metadata': {'name': WALLET_SECRET, 'namespace': WALLET_NAMESPACE, 'labels': {
                'app.kubernetes.io/name': 'ztd-openbao-bootstrap', 'ztd.facis.io/service-token': 'ocm-wallet'}},
            'stringData': {'openbao-token': token, 'policy-sha256': digest}}
        uid = run(self.base + ['create', '-f', '-', '-o', 'jsonpath={.metadata.uid}'], json.dumps(manifest)).strip()
        if not uid:
            raise RuntimeError('the Secret was not created: ' + WALLET_SECRET)
        self.wallet_secret_uid = uid
        self.record.event('wallet-secret-created', secret=WALLET_NAMESPACE + '/' + WALLET_SECRET)

    def unstore_wallet(self):
        # Delete only the Secret this run created, by its recorded UID. Without one (the create did
        # not answer), the Secret is this run's only if it holds the token this run issued; another
        # owner's Secret is left alone.
        if not self.wallet_secret_uid:
            found = run(self.base + ['get', 'secret', WALLET_SECRET, '-n', WALLET_NAMESPACE, '--ignore-not-found', '-o', 'json'])
            if not found.strip():
                return
            secret = json.loads(found)
            held = base64.b64decode(secret.get('data', {}).get('openbao-token', '')).decode(errors='replace')
            if not self.provision or not self.provision.wallet_token or held != self.provision.wallet_token:
                self.record.event('wallet-secret-of-another-owner-left')
                return
            self.wallet_secret_uid = secret['metadata']['uid']
        options = {'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': self.wallet_secret_uid}}
        run(self.base + ['delete', '--raw', '/api/v1/namespaces/' + WALLET_NAMESPACE + '/secrets/' + WALLET_SECRET,
            '-f', '-'], json.dumps(options))
        self.record.event('wallet-secret-removed')

    def verify_wallet_secret(self):
        # What the wallet will read: the token that was issued and the hash the chart compares.
        data = self.get('secret', WALLET_SECRET, WALLET_NAMESPACE)['data']
        if set(data) != {'openbao-token', 'policy-sha256'}:
            raise RuntimeError('the Secret holds other keys than the two expected')
        if base64.b64decode(data['openbao-token']).decode() != self.provision.wallet_token:
            raise RuntimeError('the Secret does not hold the issued token')
        if base64.b64decode(data['policy-sha256']).decode() != wallet_policy_hash():
            raise RuntimeError('the Secret does not hold the reviewed policy hash')
        self.record.event('wallet-secret-verified', policySha256=wallet_policy_hash())

    def verify_kubernetes_login(self):
        # Real logins with short-lived tokens of the two ServiceAccounts, minted by the API server:
        # each role admits its own account for the OpenBao audience only and issues a token with
        # its reviewed policy alone; every token is revoked at once and never written or printed.
        def jwt(account, audience):
            return run(self.base + ['-n', KUBE_NAMESPACE, 'create', 'token', account,
                '--audience', audience, '--duration', '10m']).strip()
        for role, account in KUBE_ACCOUNTS.items():
            name = 'ztd-m3-' + role
            _, body = self.api.call('POST', 'auth/kubernetes/login', {'role': name, 'jwt': jwt(account, KUBE_AUDIENCE)})
            token = body['auth']['client_token']
            try:
                _, lookup = self.api.call('GET', 'auth/token/lookup-self', token=token)
                data = lookup['data']
                if set(data['policies']) != {'default', name} or data['ttl'] > KUBE_TTL_SECONDS:
                    raise RuntimeError('Kubernetes auth login token has unexpected policies or ttl')
            finally:
                self.api.call('POST', 'auth/token/revoke-self', token=token)
            self.api.call('POST', 'auth/kubernetes/login', {'role': name, 'jwt': jwt(account, 'not-' + KUBE_AUDIENCE)},
                accepted=(400, 403))
            other = next(a for r, a in KUBE_ACCOUNTS.items() if r != role)
            self.api.call('POST', 'auth/kubernetes/login', {'role': name, 'jwt': jwt(other, KUBE_AUDIENCE)},
                accepted=(400, 403))
        self.record.event('kubernetes-auth-logins-verified', roles=sorted('ztd-m3-' + r for r in KUBE_ACCOUNTS),
            refused=['wrong-audience', 'other-service-account'])

    def secret_create(self, name, token, install):
        # `create` refuses a Secret that exists; the manifest goes over stdin and nothing of it is printed.
        role = next(r for r, (_, secret) in WSTACK_TOKENS.items() if secret == name)
        manifest = {'apiVersion': 'v1', 'kind': 'Secret', 'type': 'Opaque',
            'metadata': {'name': name, 'namespace': WALLET_NAMESPACE, 'labels': {'ztd.facis.io/service-token': role},
                'annotations': {WSTACK_INSTALL_ANNOTATION: install}},
            'stringData': {WSTACK_SECRET_KEY: token}}
        uid = run(self.base + ['create', '-f', '-', '-o', 'jsonpath={.metadata.uid}'], json.dumps(manifest)).strip()
        if not uid:
            raise RuntimeError('the Secret was not created: ' + name)
        self.record.event('secret-created', secret=WALLET_NAMESPACE + '/' + name)
        return uid

    def secret_read(self, name):
        """A Secret of ztd-mgmt, or None when there is no such Secret."""
        found = run(self.base + ['get', 'secret', name, '-n', WALLET_NAMESPACE, '--ignore-not-found', '-o', 'json'])
        return json.loads(found) if found.strip() else None

    def secret_info(self, name):
        """A Secret's UID, the install ID it carries and its resourceVersion, or None."""
        secret = self.secret_read(name)
        if secret is None:
            return None
        meta = secret['metadata']
        return {'uid': meta['uid'], 'install': (meta.get('annotations') or {}).get(WSTACK_INSTALL_ANNOTATION),
            'version': meta['resourceVersion']}

    def secret_delete(self, name, uid, version):
        # Under the UID and resourceVersion that were checked: a Secret replaced or changed since is
        # not deleted.
        options = {'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': uid, 'resourceVersion': version}}
        run(self.base + ['delete', '--raw', '/api/v1/namespaces/' + WALLET_NAMESPACE + '/secrets/' + name,
            '-f', '-'], json.dumps(options))
        self.record.event('secret-removed', secret=WALLET_NAMESPACE + '/' + name)

    def secrets_check(self, tokens):
        # What the two services will read: the key they name and the token that was issued.
        for name, token in tokens.items():
            data = self.get('secret', name, WALLET_NAMESPACE).get('data') or {}
            if set(data) != {WSTACK_SECRET_KEY}:
                raise RuntimeError('the Secret holds other keys than the one expected: ' + name)
            if base64.b64decode(data[WSTACK_SECRET_KEY]).decode() != token:
                raise RuntimeError('the Secret does not hold the issued token: ' + name)
        self.record.event('wstack-secrets-verified', secrets=sorted(tokens))

    def verify_wstack_logins(self, installed):
        # The store's role with a real, short-lived ServiceAccount token: the wallet's key is in its
        # rights while the presentation is installed, out of them once it is backed out. The login
        # token is revoked at once and never written or printed.
        def jwt(account):
            return run(self.base + ['-n', KUBE_NAMESPACE, 'create', 'token', account,
                '--audience', KUBE_AUDIENCE, '--duration', '10m']).strip()
        account = KUBE_ACCOUNTS['token-store']
        _, body = self.api.call('POST', 'auth/kubernetes/login', {'role': STORE_POLICY, 'jwt': jwt(account)})
        token = body['auth']['client_token']
        try:
            paths = [WALLET_MOUNTS[0] + '/keys/' + WALLET_KEY, WALLET_MOUNTS[0] + '/sign/' + WALLET_KEY]
            _, caps = self.api.call('POST', 'sys/capabilities-self', {'paths': paths}, token)
            of = lambda path: caps.get(path, caps.get('data', {}).get(path))
            if [of(path) for path in paths] != ([['read'], ['update']] if installed else [['deny'], ['deny']]):
                raise RuntimeError("the store's rights on the wallet's key are not as expected")
        finally:
            self.api.call('POST', 'auth/token/revoke-self', token=token)
        if installed:
            # The verifier's ServiceAccount comes with its install, after this run: what can be shown
            # here is that the role refuses another account. A login that is let in is revoked at once.
            status, body = self.api.call('POST', 'auth/kubernetes/login', {'role': WSTACK_ROLE, 'jwt': jwt(account)},
                accepted=(200, 400, 403))
            if status == 200:
                self.api.call('POST', 'auth/token/revoke-self', token=body['auth']['client_token'])
                raise RuntimeError("the verifier's role let another ServiceAccount in: " + WSTACK_ROLE)
        self.record.event('wstack-logins-verified', storeHasWalletKey=installed,
            refused=['other-service-account'] if installed else [])

    def execute(self):
        try:
            self.preflight()
            # A timeout can hide a successful write. Always reconcile the captured configuration.
            self.modified = True
            run(self.base + ['patch', 'configmap', 'ztd-openbao-config', '-n', 'ztd-mgmt',
                '--type=json', '--patch-file', str(self.args.plan / 'enable.patch.json')])
            self.record.event('approved-temporary-listener-setting-applied')
            self.restart()
            wallet = getattr(self.args, 'wallet_service_token', False)
            wstack = getattr(self.args, 'wstack_presentation', False)
            self.provision = Provision(self.api, self.share, self.args.private_dir, self.record,
                tokens_only=self.args.tokens_only, kube_auth=self.args.configure_kubernetes_auth,
                wallet=wallet, store=self.store_wallet, unstore=self.unstore_wallet,
                check_stored=self.verify_wallet_secret, wstack=wstack, back_out=self.back_out,
                secrets=SimpleNamespace(create=self.secret_create, read=self.secret_info, delete=self.secret_delete,
                    check=self.secrets_check),
                check_logins=self.verify_kubernetes_login if self.args.configure_kubernetes_auth
                    else lambda: self.verify_wstack_logins(True))
            self.provision.create()
            if self.back_out is not None:
                self.verify_wstack_logins(False)
        finally:
            CLEANING['active'] = True
            cleanup_errors = []
            cleanup_pending = False
            if self.provision:
                try:
                    # The undo and the administrator's revocation need the API: a port-forward that
                    # died takes them with it unless it is opened again.
                    if self.forward is None or self.forward.poll() is not None:
                        self.connect()
                    self.provision.cleanup()
                except Exception as error:
                    cleanup_errors.append(safe(error))
                    cleanup_pending = self.provision.root is not None
            if self.modified:
                try:
                    cm = self.get('configmap', 'ztd-openbao-config')
                    current = hashlib.sha256(cm['data'][self.plan['field']].encode()).hexdigest()
                    if current == self.plan['temporarySHA256']:
                        run(self.base + ['patch', 'configmap', 'ztd-openbao-config', '-n', 'ztd-mgmt',
                            '--type=json', '--patch-file', str(self.args.plan / 'restore.patch.json')])
                        self.record.event('original-configmap-restored')
                    elif current != self.plan['beforeSHA256']:
                        raise RuntimeError('unexpected concurrent configuration change; refusing overwrite')
                    if self.restart_attempted:
                        self.restart()
                    if cleanup_pending:
                        # The administrator is still alive: once more, over the new connection.
                        self.provision.cleanup()
                        cleanup_pending = False
                        cleanup_errors.clear()
                        self.record.event('cleanup-completed-on-second-attempt')
                    cm = self.get('configmap', 'ztd-openbao-config')
                    if hashlib.sha256(cm['data'][self.plan['field']].encode()).hexdigest() != self.plan['beforeSHA256']:
                        raise RuntimeError('original configuration hash not restored')
                    self.api.call('GET', 'sys/generate-root/attempt', accepted=(405,))
                    self.api.call('GET', 'auth/token/lookup-self', token=self.verify_token)
                    _, fixture = self.api.call('GET', 'secret/data/ztd-fixture/canary', token=self.verify_token)
                    if hashlib.sha256(json.dumps(fixture['data'], sort_keys=True).encode()).hexdigest() != self.fixture_hash:
                        raise RuntimeError('existing fixture data changed')
                    if self.provision and self.provision.success:
                        if self.args.configure_kubernetes_auth:
                            self.verify_kubernetes_login()
                        elif getattr(self.args, 'wallet_service_token', False):
                            self.provision.verify_wallet()
                            self.verify_wallet_secret()
                        elif getattr(self.args, 'wstack_presentation', False):
                            self.provision.verify_wstack()
                            self.secrets_check({secret: self.provision.wstack_tokens[role]
                                for role, (_, secret) in WSTACK_TOKENS.items()})
                            self.verify_wstack_logins(True)
                        elif self.back_out is not None:
                            self.verify_wstack_logins(False)
                        else:
                            self.provision.verify()
                    self.record.event('original-configuration-health-and-endpoint-restored')
                    self.modified = False
                except Exception as error:
                    cleanup_errors.append(safe(error))
            self.disconnect()
            self.share = self.verify_token = None
            if cleanup_errors:
                self.record.event('restoration-or-revocation-unverified', failures=cleanup_errors)
                raise RuntimeError('manual recovery required; see safe residual-state record')


# A closed terminal or a dropped session must not end a run with the listener open and the
# administrator alive: the signal becomes an error, so the run's own cleanup happens. Once the
# cleanup has begun, further signals are ignored.
CLEANING = {'active': False}


def interrupted(signum, frame):
    if CLEANING['active']:
        return
    CLEANING['active'] = True
    raise RuntimeError('interrupted by signal ' + str(signum))


def temporary_config(before):
    """The listener configuration with the generate-root endpoints opened, or an error."""
    if before.count(LISTENER) != 1:
        raise RuntimeError('expected exactly one TCP listener in the configuration')
    if LISTENER_OPTION in before:
        raise RuntimeError('the configuration already names the generate-root option; refusing to plan over it')
    return before.replace(LISTENER, LISTENER + '\n ' + LISTENER_OPTION + ' = false')


def plan(args, record):
    """Write the plan a run needs, from reads only: the two patches pinned to the ConfigMap as it
    is now, and the manifest that names them. Nothing on the cluster is changed."""
    base = [str(args.kubectl), '--kubeconfig', str(args.kubeconfig), '--request-timeout=20s']
    ns = json.loads(run(base + ['get', 'namespace', 'kube-system', '-o', 'json']))
    if ns['metadata']['uid'] != UID:
        raise RuntimeError('cluster identity mismatch')
    cm = json.loads(run(base + ['get', 'configmap', 'ztd-openbao-config', '-n', 'ztd-mgmt', '-o', 'json']))
    if CONFIG_FIELD not in cm.get('data', {}):
        raise RuntimeError('the configuration field is missing: ' + CONFIG_FIELD)
    before = cm['data'][CONFIG_FIELD]
    temporary = temporary_config(before)
    path = '/data/' + CONFIG_FIELD.replace('~', '~0').replace('/', '~1')
    enable = [{'op': 'test', 'path': '/metadata/uid', 'value': cm['metadata']['uid']},
        {'op': 'test', 'path': '/metadata/resourceVersion', 'value': cm['metadata']['resourceVersion']},
        {'op': 'test', 'path': path, 'value': before},
        {'op': 'replace', 'path': path, 'value': temporary}]
    restore = [{'op': 'test', 'path': '/metadata/uid', 'value': cm['metadata']['uid']},
        {'op': 'test', 'path': path, 'value': temporary},
        {'op': 'replace', 'path': path, 'value': before}]
    # Written beside its place and moved there whole: a plan directory is complete or absent.
    args.plan.parent.mkdir(parents=True, exist_ok=True)
    partial = args.plan.with_name(args.plan.name + '.partial-' + uuid.uuid4().hex[:8])
    partial.mkdir(mode=0o700)
    files = {}
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    try:
        for name, patch in (('enable.patch.json', enable), ('restore.patch.json', restore)):
            text = json.dumps(patch, indent=2) + '\n'
            (partial / name).write_text(text)
            files[name] = sha(text)
        (partial / 'manifest.json').write_text(json.dumps({'clusterUID': UID, 'field': CONFIG_FIELD,
            'configMapUID': cm['metadata']['uid'], 'resourceVersion': cm['metadata']['resourceVersion'],
            'beforeSHA256': sha(before), 'temporarySHA256': sha(temporary), 'patchFiles': files}, indent=2) + '\n')
        if args.plan.exists():
            raise RuntimeError('the plan directory already exists; refusing to overwrite a reviewed plan')
        os.rename(partial, args.plan)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    record.event('plan-written', plan=str(args.plan), resourceVersion=cm['metadata']['resourceVersion'],
        beforeSHA256=sha(before), temporarySHA256=sha(temporary), patchFiles=files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['self-test', 'plan', 'run'])
    parser.add_argument('--out', type=Path, required=True, help='the record directory; must not exist')
    parser.add_argument('--private-dir', type=Path, help='run: the directory for private residual state; must not exist')
    parser.add_argument('--plan', type=Path,
        help='plan: the directory to write, which must not exist; run: the reviewed plan directory to read')
    parser.add_argument('--kubectl', type=Path)
    parser.add_argument('--kubeconfig', type=Path)
    parser.add_argument('--approved-zone-b-recovery', action='store_true')
    parser.add_argument('--tokens-only', action='store_true',
        help='reuse the existing reviewed keys and policies; issue new scoped tokens only')
    parser.add_argument('--configure-kubernetes-auth', action='store_true',
        help='enable auth/kubernetes and the two reviewed workload roles; issue no token')
    parser.add_argument('--wallet-service-token', action='store_true',
        help="issue the OCM wallet's service token: its two engines, policy, periodic token and Secret")
    parser.add_argument('--wstack-presentation', action='store_true',
        help="the W-Stack presentation's keys, policies, verifier role, two tokens and Secrets, and the "
             "store's policy replaced")
    parser.add_argument('--wstack-back-out', action='store_true',
        help='take the W-Stack presentation away again, from --install-state; the keys stay')
    parser.add_argument('--install-state', type=Path,
        help="wstack back-out: the install run's residual-state file (revocation.json of its private directory)")
    args = parser.parse_args()
    modes = [flag for flag, on in (('--tokens-only', args.tokens_only),
        ('--configure-kubernetes-auth', args.configure_kubernetes_auth),
        ('--wallet-service-token', args.wallet_service_token),
        ('--wstack-presentation', args.wstack_presentation), ('--wstack-back-out', args.wstack_back_out)) if on]
    if modes and args.action != 'run':
        parser.error(modes[0] + ' is a mode of run; ' + args.action + ' takes none')
    if args.out.exists():
        parser.error('the record directory already exists; refusing to overwrite a record')
    if len(modes) > 1:
        parser.error(' and '.join(modes) + ' are exclusive')
    if bool(args.install_state) != args.wstack_back_out:
        parser.error('--install-state goes with --wstack-back-out, and only with it')
    if args.install_state:
        # Before the cluster is touched; preflight reads it again for the run.
        try:
            state = json.loads(args.install_state.read_bytes())
        except (OSError, ValueError) as error:
            parser.error('the install state cannot be read as JSON: ' + type(error).__name__)
        try:
            problem = back_out_problem(state)
        except (OSError, RuntimeError) as error:
            parser.error('the reviewed W-Stack policy texts cannot be read: ' + safe(error))
        if problem:
            parser.error(problem)
    if args.action == 'plan':
        if not all([args.plan, args.kubectl, args.kubeconfig]):
            parser.error('plan needs --plan (a new directory), --kubectl and --kubeconfig')
        if args.plan.exists():
            parser.error('the plan directory already exists; refusing to overwrite a reviewed plan')
    if args.action == 'run':
        if not all([args.approved_zone_b_recovery, args.private_dir, args.plan, args.kubectl, args.kubeconfig]):
            parser.error('run needs explicit approved scope and all named input paths')
        if args.private_dir.exists():
            parser.error('private output already exists; refusing credential overwrite')
        args.private_dir.mkdir(mode=0o700, parents=True)
    record = Record(args.out, args.action, modes[0] if modes else None)
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, interrupted)
    try:
        if args.action == 'self-test':
            self_test(args, record)
        elif args.action == 'plan':
            plan(args, record)
        else:
            Cluster(args, record).execute()
        record.finish(True)
        return 0
    except Exception as error:
        # Deliberately do not print exception tracebacks, private data or HTTP bodies.
        record.event('operation-failed', error=safe(error))
        record.finish(False)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
