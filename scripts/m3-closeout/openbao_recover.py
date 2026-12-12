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
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(value)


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
            raise RuntimeError(method + ' ' + path + ': HTTP ' + str(status))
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


class Provision:
    def __init__(self, api, share, private, record, tokens_only=False, kube_auth=False, wallet=False,
                 store=None, unstore=None, check_stored=None):
        self.api, self.share, self.private, self.record = api, share, private, record
        self.tokens_only = tokens_only
        self.kube_auth = kube_auth
        # wallet: issue the OCM wallet's service token. store(token, policy hash) puts it where the
        # wallet reads it (the Secret), check_stored() reads it back and unstore() takes it away
        # again; the token is never written to a file or a record.
        self.wallet, self.store, self.unstore, self.check_stored = wallet, store, unstore, check_stored
        self.wallet_token = None
        self.created_mounts = []
        # A store that fails may still have happened (a timeout can hide a successful write), so
        # cleanup goes by the attempt, not by the answer.
        self.store_attempted = False
        self.stored = False
        self.auth_enabled = False
        self.roles_written = []
        self.root = None
        self.nonce = None
        self.tokens = {}
        self.accessors = {}
        self.policies = []
        self.created_keys = []
        self.success = False

    def checkpoint(self):
        private_write(self.private / 'revocation.json', json.dumps({
            'createdKeys': self.created_keys, 'createdPolicies': self.policies,
            'tokenAccessors': self.accessors, 'attemptNonce': self.nonce,
            'kubernetesAuthEnabled': self.auth_enabled, 'kubernetesRoles': self.roles_written,
            'createdMounts': self.created_mounts, 'walletSecretStored': self.stored,
            'walletSecretStoreAttempted': self.store_attempted,
        }, indent=2) + '\n')

    def generate(self):
        _, state = self.api.call('GET', 'sys/generate-root/attempt')
        if state.get('started'):
            raise RuntimeError('another root generation attempt exists; refusing to interfere')
        _, state = self.api.call('POST', 'sys/generate-root/attempt', {})
        self.nonce, otp = state['nonce'], state['otp']
        self.checkpoint()
        _, result = self.api.call('POST', 'sys/generate-root/update', {'nonce': self.nonce, 'key': self.share})
        if not result.get('complete'):
            raise RuntimeError('root generation did not complete with the approved share')
        encoded = result.get('encoded_token') or result.get('encoded_root_token')
        raw = base64.b64decode(encoded + '=' * (-len(encoded) % 4))
        mask = otp.encode()
        if len(raw) != len(mask):
            raise RuntimeError('encoded root token and OTP lengths differ')
        self.root = bytes(a ^ b for a, b in zip(raw, mask)).decode()
        _, lookup = self.api.call('GET', 'auth/token/lookup-self', token=self.root)
        if lookup['data'].get('policies') != ['root']:
            raise RuntimeError('generated token does not have the expected root policy')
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
                self.api.call('POST', 'transit/keys/' + key,
                    {'type': 'ecdsa-p256', 'exportable': False, 'allow_plaintext_backup': False}, self.root)
                self.created_keys.append(key)
                self.checkpoint()
                policy_text = (REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text()
                self.api.call('PUT', 'sys/policies/acl/' + policy, {'policy': policy_text}, self.root)
                self.policies.append(policy)
                self.checkpoint()
            _, response = self.api.call('POST', 'auth/token/create-orphan', {
                'policies': [policy], 'period': '24h', 'explicit_max_ttl': '168h',
                'display_name': policy, 'no_default_policy': False,
            }, self.root)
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
        # The server reviews each login with its own pod's CA and rotating token (auth-delegator).
        self.api.call('POST', 'auth/kubernetes/config', KUBE_CONFIG, self.root)
        for role in KUBE_ACCOUNTS:
            name = 'ztd-m3-' + role
            self.api.call('POST', 'auth/kubernetes/role/' + name, kube_role(role), self.root)
            self.roles_written.append(name)
            self.checkpoint()
        self.verify_kubernetes_auth()
        self.record.event('kubernetes-auth-configured', namespace=KUBE_NAMESPACE,
            roles={'ztd-m3-' + r: KUBE_ACCOUNTS[r] for r in KUBE_ACCOUNTS}, audience=KUBE_AUDIENCE,
            ttlSeconds=KUBE_TTL_SECONDS, newMount=self.auth_enabled)

    def verify_kubernetes_auth(self):
        _, config = self.api.call('GET', 'auth/kubernetes/config', token=self.root)
        if config['data'].get('kubernetes_host') != KUBE_CONFIG['kubernetes_host']:
            raise RuntimeError('Kubernetes auth configuration differs')
        _, roles = self.api.call('GET', 'auth/kubernetes/role?list=true', token=self.root)
        if sorted(roles['data']['keys']) != sorted('ztd-m3-' + r for r in KUBE_ACCOUNTS):
            raise RuntimeError('Kubernetes auth holds roles other than the two reviewed ones')
        for role in KUBE_ACCOUNTS:
            _, body = self.api.call('GET', 'auth/kubernetes/role/ztd-m3-' + role, token=self.root)
            data, want = body['data'], kube_role(role)
            if any(data.get(k) != v for k, v in want.items()):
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
            signature = base64.b64decode(response['data']['signature'].split(':', 2)[2])
            with tempfile.TemporaryDirectory(prefix='ztd-key-check-') as directory:
                temp = Path(directory)
                private_write(temp / 'public.pem', pem)
                (temp / 'payload').write_bytes(payload)
                (temp / 'signature').write_bytes(signature)
                run(['openssl', 'dgst', '-sha256', '-verify', str(temp / 'public.pem'),
                     '-signature', str(temp / 'signature'), str(temp / 'payload')])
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
            if not self.success and self.kube_auth:
                for name in self.roles_written:
                    try:
                        self.api.call('DELETE', 'auth/kubernetes/role/' + name, token=self.root)
                    except Exception:
                        failures.append('role-removal:' + name)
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
                self.record.event('temporary-administrator-revoked-and-refused')
            except Exception:
                failures.append('temporary-administrator-revocation')
        elif self.nonce:
            try:
                _, state = self.api.call('GET', 'sys/generate-root/attempt')
                if state.get('started') and state.get('nonce') == self.nonce:
                    self.api.call('DELETE', 'sys/generate-root/attempt')
                    self.record.event('owned-generation-attempt-cancelled')
            except Exception:
                failures.append('generation-attempt-cleanup')
        try:
            self.checkpoint()
        except Exception:
            failures.append('residual-state-file')
        if failures:
            self.record.event('cleanup-failed', operations=failures)
            raise RuntimeError('administrator cleanup incomplete')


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
        finally:
            if started:
                run(['docker', 'rm', '-f', '-v', name])


class Cluster:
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
            self.provision = Provision(self.api, self.share, self.args.private_dir, self.record,
                tokens_only=self.args.tokens_only, kube_auth=self.args.configure_kubernetes_auth,
                wallet=wallet, store=self.store_wallet, unstore=self.unstore_wallet,
                check_stored=self.verify_wallet_secret)
            self.provision.create()
            if self.args.configure_kubernetes_auth:
                self.verify_kubernetes_login()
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
    args = parser.parse_args()
    modes = [flag for flag, on in (('--tokens-only', args.tokens_only),
        ('--configure-kubernetes-auth', args.configure_kubernetes_auth),
        ('--wallet-service-token', args.wallet_service_token)) if on]
    if modes and args.action != 'run':
        parser.error(modes[0] + ' is a mode of run; ' + args.action + ' takes none')
    if args.out.exists():
        parser.error('the record directory already exists; refusing to overwrite a record')
    if sum([args.tokens_only, args.configure_kubernetes_auth, args.wallet_service_token]) > 1:
        parser.error('--tokens-only, --configure-kubernetes-auth and --wallet-service-token are exclusive')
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
