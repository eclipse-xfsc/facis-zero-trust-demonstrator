import hashlib
import importlib.util
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[2] / 'scripts/m3-closeout/openbao_recover.py'
spec = importlib.util.spec_from_file_location('openbao_recover', PATH)
recover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recover)


class Record:
    """The steps by name, and each event whole: what a leak check reads."""
    def __init__(self):
        self.steps, self.events = [], []

    def event(self, step, **fields):
        self.steps.append(step)
        self.events.append({'step': step, **fields})


class API:
    def __init__(self, fail_policy=False, active=False):
        self.calls = []
        self.fail_policy = fail_policy
        self.active = active

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if self.fail_policy and method == 'DELETE' and path.startswith('sys/policies/'):
            raise RuntimeError('injected policy removal failure')
        if path == 'sys/generate-root/attempt':
            return 200, {'started': self.active}
        if path == 'secret/data/ztd-fixture/canary':
            return 200, {'data': {'preserved': True}}
        return (403 if accepted == (403,) else 200), {}


class RecoveryTests(unittest.TestCase):
    def test_kubectl_raw_delete_preserves_uid_precondition(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_DELETE(self):
                if self.headers.get('Transfer-Encoding') == 'chunked':
                    body = bytearray()
                    while True:
                        size = int(self.rfile.readline().split(b';')[0], 16)
                        if not size:
                            self.rfile.readline()
                            break
                        body.extend(self.rfile.read(size))
                        self.rfile.read(2)
                else:
                    body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                requests.append((self.path, json.loads(body)))
                payload = b'{"kind":"Status","apiVersion":"v1","status":"Success","code":200}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server = HTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / 'client.json'
                config.write_text(json.dumps({'apiVersion':'v1','kind':'Config',
                    'clusters':[{'name':'test','cluster':{'server':'http://127.0.0.1:'+str(server.server_port)}}],
                    'contexts':[{'name':'test','context':{'cluster':'test','user':'test'}}],
                    'users':[{'name':'test','user':{}}], 'current-context':'test'}))
                options = {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':'owned-pod-uid',
                    'resourceVersion':'42'}}
                result = subprocess.run([os.environ['M3_KUBECTL'], '--kubeconfig', str(config),
                    'delete','--raw','/api/v1/namespaces/test/pods/test','-f','-'],
                    input=json.dumps(options),capture_output=True,text=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(requests, [('/api/v1/namespaces/test/pods/test', options)])
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_foreign_generation_attempt_is_not_cancelled(self):
        with tempfile.TemporaryDirectory() as directory:
            api = API(active=True)
            provision = recover.Provision(api, 'test-share', Path(directory), Record())
            with self.assertRaisesRegex(RuntimeError, 'another root generation'):
                provision.generate()
            provision.cleanup()
            self.assertEqual(api.calls, [('GET', 'sys/generate-root/attempt')])

    def test_success_revokes_root_and_preserves_orphan_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            api, record = API(), Record()
            provision = recover.Provision(api, 'test-share', Path(directory), record)
            provision.root = 'test-only'
            provision.accessors = {'temporary-root': 'root-reference', 'connector': 'connector-reference'}
            provision.success = True
            provision.cleanup()
            self.assertIsNone(provision.root)
            self.assertEqual(api.calls, [('POST', 'auth/token/revoke-self'), ('GET', 'auth/token/lookup-self')])
            self.assertIn('temporary-administrator-revoked-and-refused', record.steps)

    def test_policy_cleanup_failure_still_revokes_root_and_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            api, record = API(fail_policy=True), Record()
            provision = recover.Provision(api, 'test-share', Path(directory), record)
            provision.root = 'test-only'
            provision.accessors = {'connector': 'connector-reference'}
            provision.policies = ['ztd-m3-connector']
            with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                provision.cleanup()
            self.assertIn(('POST', 'auth/token/revoke-accessor'), api.calls)
            self.assertIn(('POST', 'auth/token/revoke-self'), api.calls)
            self.assertIn('cleanup-failed', record.steps)

    def test_timed_out_apply_is_reconciled_before_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            obj = recover.Cluster.__new__(recover.Cluster)
            obj.args = SimpleNamespace(plan=Path(directory))
            obj.record = Record()
            obj.base = ['kubectl']
            obj.modified = obj.restart_attempted = False
            obj.provision = None
            obj.api = API()
            obj.verify_token = 'test-only'
            obj.preflight = lambda: None
            obj.disconnect = lambda: None
            obj.share = 'test-share'
            obj.fixture_hash = hashlib.sha256(json.dumps({'preserved': True}, sort_keys=True).encode()).hexdigest()
            obj.plan = {'field': 'config', 'temporarySHA256': hashlib.sha256(b'temporary').hexdigest(),
                        'beforeSHA256': hashlib.sha256(b'original').hexdigest()}
            current = ['temporary']
            obj.get = lambda *_: {'data': {'config': current[0]}}
            restored = []

            def command(argv, data=None):
                if str(argv[-1]).endswith('enable.patch.json'):
                    raise RuntimeError('injected transport timeout after write')
                if str(argv[-1]).endswith('restore.patch.json'):
                    current[0] = 'original'
                    restored.append(True)
                    return ''
                raise AssertionError('unexpected command')

            with patch.object(recover, 'run', command):
                with self.assertRaisesRegex(RuntimeError, 'transport timeout'):
                    obj.execute()
            self.assertTrue(restored)
            self.assertFalse(obj.modified)
            self.assertIn('original-configuration-health-and-endpoint-restored', obj.record.steps)

    def test_a_lost_connection_is_opened_again_and_a_failed_cleanup_is_repeated_after_the_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            obj = recover.Cluster.__new__(recover.Cluster)
            obj.args = SimpleNamespace(plan=Path(directory), private_dir=Path(directory) / 'private',
                tokens_only=False, configure_kubernetes_auth=False, wallet_service_token=True)
            obj.record = Record()
            obj.base = ['kubectl']
            obj.modified = obj.restart_attempted = False
            obj.provision = None
            obj.api = API()
            obj.verify_token = 'test-only'
            obj.preflight = lambda: None
            obj.disconnect = lambda: None
            obj.share = 'test-share'
            obj.fixture_hash = hashlib.sha256(json.dumps({'preserved': True}, sort_keys=True).encode()).hexdigest()
            obj.plan = {'field': 'config', 'temporarySHA256': hashlib.sha256(b'temporary').hexdigest(),
                        'beforeSHA256': hashlib.sha256(b'original').hexdigest()}
            current = ['original']
            obj.get = lambda *_: {'data': {'config': current[0]}}
            obj.forward = SimpleNamespace(poll=lambda: 1)  # the port-forward has exited
            connections, cleanups = [], []
            obj.connect = lambda: connections.append(True)
            def restart():
                obj.restart_attempted = True
            obj.restart = restart

            class Attempt:
                success, root = False, 'test-only'
                def __init__(self, *_, **__):
                    pass
                def create(self):
                    raise RuntimeError('injected provisioning failure')
                def cleanup(self):
                    cleanups.append(True)
                    if len(cleanups) == 1:
                        raise OSError('connection refused')
                    self.root = None

            def command(argv, data=None):
                current[0] = 'temporary' if str(argv[-1]).endswith('enable.patch.json') else 'original'
                return ''

            with patch.object(recover, 'run', command), patch.object(recover, 'Provision', Attempt):
                with self.assertRaisesRegex(RuntimeError, 'injected provisioning failure'):
                    obj.execute()
            self.assertEqual((connections, len(cleanups)), ([True], 2))
            self.assertIn('cleanup-completed-on-second-attempt', obj.record.steps)
            self.assertNotIn('restoration-or-revocation-unverified', obj.record.steps)
            self.assertFalse(obj.modified)

    def test_the_kubernetes_auth_logins_run_inside_the_attempt_so_a_refused_one_undoes_it(self):
        with tempfile.TemporaryDirectory() as directory:
            obj = recover.Cluster.__new__(recover.Cluster)
            obj.args = SimpleNamespace(plan=Path(directory), private_dir=Path(directory) / 'private',
                tokens_only=False, configure_kubernetes_auth=True)
            obj.record = Record()
            obj.base = ['kubectl']
            obj.modified = obj.restart_attempted = False
            obj.provision = None
            obj.back_out = None
            obj.api = API()
            obj.forward = SimpleNamespace(poll=lambda: None)
            obj.verify_token = 'test-only'
            obj.fixture_hash = hashlib.sha256(json.dumps({'preserved': True}, sort_keys=True).encode()).hexdigest()
            obj.disconnect = lambda: None
            obj.preflight = lambda: None
            obj.share = 'test-share'
            obj.restart = lambda: None
            obj.plan = {'field': 'config', 'temporarySHA256': hashlib.sha256(b'temporary').hexdigest(),
                        'beforeSHA256': hashlib.sha256(b'original').hexdigest()}
            obj.get = lambda *_: {'data': {'config': 'original'}}
            logins, seen = [], {}
            def refused():
                logins.append(True)
                raise RuntimeError('injected login refusal')
            obj.verify_kubernetes_login = refused

            class Attempt:
                success, root = False, None
                def __init__(self, *_, check_logins=None, **__):
                    seen['check_logins'] = check_logins
                def create(self):
                    seen['check_logins']()
                def cleanup(self):
                    seen['cleaned'] = self.success

            with patch.object(recover, 'run', lambda *a, **k: ''), patch.object(recover, 'Provision', Attempt):
                with self.assertRaisesRegex(RuntimeError, 'injected login refusal'):
                    obj.execute()
            # Once, inside the attempt: the cleanup sees a run that did not succeed.
            self.assertEqual((logins, seen['cleaned']), ([True], False))


class GenerateAPI:
    """sys/generate-root: an attempt that answers with a nonce; the share's submission loses its answer,
    after the server completed the attempt or before it took the share."""
    def __init__(self, completed, answer=None):
        self.calls, self.completed, self.started, self.answer = [], completed, False, answer

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if path == 'sys/generate-root/attempt':
            if method == 'POST':
                self.started = True
                return 200, {'started': True, 'nonce': 'test-nonce', 'otp': 'test-otp'}
            if method == 'DELETE':
                self.started = False
                return 204, {}
            return 200, {'started': self.started, 'nonce': 'test-nonce' if self.started else ''}
        if path == 'sys/generate-root/update':
            if self.completed:
                self.started = False
            if self.answer is not None:
                return 200, self.answer
            raise RuntimeError('injected lost answer')
        return 200, {}


class RootGenerationTests(unittest.TestCase):
    def test_a_lost_answer_to_the_share_ends_with_a_root_token_that_may_be_left_and_says_so(self):
        for completed in (True, False):
            with self.subTest(completed=completed), tempfile.TemporaryDirectory() as directory:
                api, record = GenerateAPI(completed), Record()
                provision = recover.Provision(api, 'test-share', Path(directory), record)
                with self.assertRaisesRegex(RuntimeError, 'injected lost answer'):
                    provision.generate()
                state = json.loads((Path(directory) / 'revocation.json').read_text())
                self.assertTrue(state['rootTokenUnaccounted'])
                if completed:
                    # The attempt is over and the token, if made, was never received: an error.
                    with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                        provision.cleanup()
                    self.assertIn('root-token-may-be-unrevoked', record.steps)
                    failed = next(e for e in record.events if e['step'] == 'cleanup-failed')
                    self.assertIn('root-token-may-be-unrevoked', failed['operations'])
                else:
                    # Still started with this run's nonce: cancelled, and no token was generated.
                    provision.cleanup()
                    self.assertIn(('DELETE', 'sys/generate-root/attempt'), api.calls)
                    self.assertNotIn('root-token-may-be-unrevoked', record.steps)
                state = json.loads((Path(directory) / 'revocation.json').read_text())
                self.assertEqual(state['rootTokenUnaccounted'], completed)


class RootAnswerTests(unittest.TestCase):
    def test_an_answer_that_cannot_be_decoded_fails_the_run_and_an_incomplete_one_does_not(self):
        cases = [
            # Complete, with a token of another length than the one-time password: never held.
            (True, {'complete': True, 'encoded_token': 'AAAA'}, 'lengths differ', True),
            # Not complete: no token, and the attempt still started is cancelled.
            (False, {'complete': False}, 'did not complete', False),
            # An answer that does not say, from an attempt no longer started: the doubt stays.
            (True, {}, 'without saying whether it completed', True),
            (True, {'complete': None, 'encoded_token': ''}, 'without saying whether it completed', True),
            # The same answer while the attempt is still this run's: no token, and it is cancelled.
            (False, {}, 'without saying whether it completed', False),
        ]
        for completed, answer, error, unaccounted in cases:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as directory:
                api, record = GenerateAPI(completed, answer), Record()
                provision = recover.Provision(api, 'test-share', Path(directory), record)
                with self.assertRaisesRegex(RuntimeError, error):
                    provision.generate()
                if unaccounted:
                    with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                        provision.cleanup()
                    self.assertIn('root-token-may-be-unrevoked', record.steps)
                else:
                    provision.cleanup()
                    self.assertIn(('DELETE', 'sys/generate-root/attempt'), api.calls)
                    self.assertNotIn('root-token-may-be-unrevoked', record.steps)


class RootProvenTests(unittest.TestCase):
    def test_a_decoded_token_whose_lookup_answer_was_lost_counts_once_it_is_revoked(self):
        with tempfile.TemporaryDirectory() as directory:
            # A complete answer that decodes against the one-time password; the lookup's answer is lost.
            api = GenerateAPI(True, {'complete': True, 'encoded_token': 'AAAAAAAAAAA='})
            served = api.call
            def call(method, path, data=None, token=None, accepted=(200, 204)):
                if path == 'auth/token/lookup-self':
                    if accepted == (403,):
                        return 403, {}
                    raise OSError('injected lost answer')
                return served(method, path, data, token, accepted)
            api.call = call
            provision = recover.Provision(api, 'test-share', Path(directory), Record())
            with self.assertRaisesRegex(OSError, 'injected lost answer'):
                provision.generate()
            self.assertTrue(provision.root_unaccounted)
            provision.cleanup()
            stored = json.loads((Path(directory) / 'revocation.json').read_text())
            self.assertEqual((provision.root, stored['rootTokenUnaccounted']), (None, False))


class DefaultModeAPI:
    """The default mode's names: keys and policies as written, an optional failed policy write, tokens
    that answer; the administrator's revocation and the mounts the mode checks."""
    def __init__(self, fail_policy=None, refuse_token=False):
        self.calls, self.keys, self.policies, self.fail_policy = [], {}, {}, fail_policy
        self.refuse_token = refuse_token

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if path == 'sys/mounts/secret':
            return 200, {'data': {'type': 'kv', 'options': {'version': '2'}}}
        if path == 'sys/mounts/transit':
            return 200, {'data': {'type': 'transit'}}
        if path.startswith('transit/keys/'):
            name = path[len('transit/keys/'):]
            if name.endswith('/config'):
                self.keys[name[:-len('/config')]]['deletion_allowed'] = True
                return 204, {}
            if method == 'POST':
                self.keys[name] = dict(data)
                return 204, {}
            if method == 'DELETE':
                if not self.keys[name].get('deletion_allowed'):
                    raise RuntimeError('deletion is not allowed for this key')
                del self.keys[name]
                return 204, {}
            return (200, {'data': self.keys[name]}) if name in self.keys else (404, {})
        if path.startswith('sys/policies/acl/'):
            name = path[len('sys/policies/acl/'):]
            if method == 'PUT':
                if name == self.fail_policy:
                    raise RuntimeError('injected policy failure')
                self.policies[name] = data['policy']
                return 204, {}
            if method == 'DELETE':
                self.policies.pop(name, None)
                return 204, {}
            return (200, {'data': {'policy': self.policies[name]}}) if name in self.policies else (404, {})
        if path == 'auth/token/create-orphan':
            if self.refuse_token:
                raise recover.Refused('POST ' + path + ': HTTP 400', 400)
            n = sum(1 for c in self.calls if c[1] == path)
            return 200, {'auth': {'client_token': 'test-token-' + str(n), 'accessor': 'accessor-' + str(n),
                'renewable': True, 'lease_duration': 86400}}
        return (403 if accepted == (403,) else 200), {}


class DefaultModeTests(unittest.TestCase):
    def attempt(self, api, directory):
        p = recover.Provision(api, 'test-share', Path(directory), Record())
        p.generate = lambda: setattr(p, 'root', 'test-only')
        return p

    def test_a_key_made_before_a_failed_policy_write_goes_and_a_retry_finds_the_names_free(self):
        with tempfile.TemporaryDirectory() as directory:
            api = DefaultModeAPI(fail_policy='ztd-m3-connector')
            p = self.attempt(api, Path(directory) / 'first')
            with self.assertRaisesRegex(RuntimeError, 'injected policy failure'):
                p.create()
            p.cleanup()
            self.assertEqual((api.keys, api.policies, p.created_keys, p.created_keys_kept), ({}, {}, [], []))
            # A new attempt passes the name checks: the key the first one made went.
            api.fail_policy = None
            retry = self.attempt(api, Path(directory) / 'second')
            with patch.object(recover.Provision, 'verify', lambda self: None):
                retry.create()
            self.assertEqual(set(api.keys), set(recover.ROLES.values()))

    def test_a_key_a_token_was_asked_for_stays_and_the_others_go(self):
        # The connector's token was issued before the store's policy write failed: the connector's key
        # may have signed something and stays, reported; the store's key goes.
        with tempfile.TemporaryDirectory() as directory:
            api, record = DefaultModeAPI(fail_policy='ztd-m3-token-store'), Record()
            p = recover.Provision(api, 'test-share', Path(directory), record)
            p.generate = lambda: setattr(p, 'root', 'test-only')
            with self.assertRaisesRegex(RuntimeError, 'injected policy failure'):
                p.create()
            p.cleanup()
            self.assertEqual(set(api.keys), {recover.ROLES['connector']})
            self.assertEqual((p.created_keys, p.created_keys_kept), ([], [recover.ROLES['connector']]))
            self.assertIn('key-kept-after-token', record.steps)
            self.assertEqual(api.policies, {})
            self.assertIn(('POST', 'auth/token/revoke-accessor'), api.calls)
            state = json.loads((Path(directory) / 'revocation.json').read_text())
            self.assertEqual(state['tokenRolesAttempted'], ['connector'])

    def test_a_token_creation_the_server_refused_leaves_no_key(self):
        with tempfile.TemporaryDirectory() as directory:
            api = DefaultModeAPI(refuse_token=True)
            p = self.attempt(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'HTTP 400'):
                p.create()
            p.cleanup()
            self.assertEqual((api.keys, api.policies, p.created_keys_kept), ({}, {}, []))


class KubeAPI:
    """sys/auth without kubernetes/; role writes merge into the stored role and reads leave out an empty
    audience, as OpenBao's; optional role-write failure."""
    def __init__(self, fail_role=False, foreign=False, mounted=False, fail_check=False):
        self.calls, self.roles, self.fail_role, self.foreign, self.mounted = [], {}, fail_role, foreign, mounted
        self.fail_check = fail_check
        self.writes = []
        self.wstack_policies = dict(recover.wstack_policies())

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if path.rsplit('/', 1)[1] in recover.WSTACK_ROLES and path.startswith('sys/policies/acl/'):
            return 200, {'data': {'policy': self.wstack_policies[path.rsplit('/', 1)[1]]}}
        if path.startswith('sys/policies/acl/'):
            role = path.rsplit('ztd-m3-', 1)[1]
            return 200, {'data': {'policy': (recover.REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text()}}
        if path == 'sys/auth':
            kubernetes = {'kubernetes/': {'type': 'jwt' if self.foreign else 'kubernetes'}} if self.foreign or self.mounted else {}
            return 200, {'data': {'token/': {'type': 'token'}, **kubernetes}}
        if path == 'auth/kubernetes/config':
            if self.fail_check and method == 'GET':
                return 200, {'data': {'kubernetes_host': 'https://elsewhere'}}
            return 200, {'data': dict(recover.KUBE_CONFIG)}
        if path == 'auth/kubernetes/role?list=true':
            return 200, {'data': {'keys': list(self.roles)}}
        if path.startswith('auth/kubernetes/role/'):
            name = path.rsplit('/', 1)[1]
            if method == 'POST':
                if self.fail_role and self.roles:
                    raise RuntimeError('injected role failure')
                self.roles[name] = {**self.roles.get(name, {}), **data}
                self.writes.append((name, data))
            elif method == 'DELETE':
                self.roles.pop(name, None)
            elif name not in self.roles and 404 in accepted:
                return 404, {}
            return 200, {'data': {k: v for k, v in self.roles.get(name, {}).items() if not (k == 'audience' and v == '')}}
        return 200, {}


class KubernetesAuthTests(unittest.TestCase):
    def provision(self, api, directory):
        p = recover.Provision(api, 'test-share', Path(directory), Record(), kube_auth=True)
        p.root = 'test-only'
        return p

    def test_two_roles_bound_to_namespace_account_audience_and_reviewed_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI()
            p = self.provision(api, directory)
            p.configure_kubernetes_auth()
            self.assertTrue(p.auth_enabled)
            self.assertIn(('POST', 'sys/auth/kubernetes'), api.calls)
            self.assertEqual(api.roles['ztd-m3-connector'], {
                'bound_service_account_names': ['ztd-connector'], 'bound_service_account_namespaces': ['ztd-m3-b'],
                'audience': 'openbao', 'token_policies': ['ztd-m3-connector'], 'token_ttl': 3600, 'token_max_ttl': 3600})
            self.assertEqual(api.roles['ztd-m3-token-store']['bound_service_account_names'], ['ztd-token-store'])
            self.assertFalse(any(path.startswith('auth/token/create') for _, path in api.calls))

    def test_failure_removes_written_roles_and_the_new_method_then_revokes_admin(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(fail_role=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'injected role failure'):
                p.configure_kubernetes_auth()
            p.cleanup()
            self.assertIn(('DELETE', 'auth/kubernetes/role/ztd-m3-connector'), api.calls)
            self.assertIn(('DELETE', 'sys/auth/kubernetes'), api.calls)
            self.assertIn(('POST', 'auth/token/revoke-self'), api.calls)
            self.assertIsNone(p.root)

    def test_a_failure_writes_back_the_roles_that_existed_and_deletes_only_those_it_created(self):
        # A rerun on a zone whose connector role is live: the final check fails after both roles were
        # written. The live role must be there again as it was, and only the new one deleted.
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(mounted=True, fail_check=True)
            live = dict(recover.kube_role('connector'), token_ttl=7200, token_max_ttl=7200, token_type='default',
                audience='')
            # As OpenBao answers a read: with the deprecated mirror of a token_ setting, without the
            # empty audience.
            api.roles['ztd-m3-connector'] = dict(live, ttl=7200)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'configuration differs'):
                p.configure_kubernetes_auth()
            self.assertEqual((p.roles_written, list(p.roles_replaced)), (['ztd-m3-token-store'], ['ztd-m3-connector']))
            p.cleanup()
            self.assertNotIn(('DELETE', 'auth/kubernetes/role/ztd-m3-connector'), api.calls)
            self.assertIn(('DELETE', 'auth/kubernetes/role/ztd-m3-token-store'), api.calls)
            # The audience the run wrote is cleared again, not kept by the merge.
            self.assertEqual(api.roles, {'ztd-m3-connector': dict(live, ttl=7200)})
            self.assertEqual(api.writes[-1], ('ztd-m3-connector', live))
            self.assertNotIn(('DELETE', 'sys/auth/kubernetes'), api.calls)
            self.assertEqual((p.roles_written, p.roles_replaced, p.root), ([], {}, None))

    def test_a_failure_of_the_real_logins_still_undoes_the_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(mounted=True)
            live = dict(recover.kube_role('token-store'), token_ttl=7200, token_max_ttl=7200)
            api.roles['ztd-m3-token-store'] = dict(live)
            p = self.provision(api, directory)
            def refused():
                raise RuntimeError('injected login refusal')
            p.check_logins = refused
            with self.assertRaisesRegex(RuntimeError, 'injected login refusal'):
                p.configure_kubernetes_auth()
            self.assertNotIn('kubernetes-auth-configured', p.record.steps)
            p.cleanup()
            self.assertEqual(api.roles, {'ztd-m3-token-store': live})

    def test_a_role_changed_since_the_run_wrote_it_is_left_and_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(mounted=True, fail_check=True)
            live = dict(recover.kube_role('connector'), token_ttl=7200, token_max_ttl=7200)
            api.roles['ztd-m3-connector'] = dict(live)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'configuration differs'):
                p.configure_kubernetes_auth()
            api.roles['ztd-m3-connector']['token_ttl'] = 60
            with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                p.cleanup()
            self.assertEqual(api.roles['ztd-m3-connector']['token_ttl'], 60)
            self.assertIn('ztd-m3-connector', p.roles_replaced)

    def test_foreign_method_at_the_path_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(foreign=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'another type'):
                p.configure_kubernetes_auth()
            self.assertFalse(api.roles)

    def test_the_roles_of_the_wstack_mode_may_stay_beside_the_two_as_reviewed_and_no_other(self):
        # With the store's M3 text back but a role of the mode left (a back-out stopped half-way), a
        # rerun must not fail its check, whose undo deletes the live roles; each must be as written.
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI()
            api.roles.update({name: recover.wstack_role(name) for name in recover.WSTACK_ROLES})
            self.provision(api, directory).configure_kubernetes_auth()
            api = KubeAPI()
            api.roles['another-role'] = recover.wstack_role('ztd-status-list')
            with self.assertRaisesRegex(RuntimeError, 'roles other than the reviewed ones'):
                self.provision(api, directory).configure_kubernetes_auth()
        # On a mount that exists (a rerun), what is refused is refused before the roles are written,
        # so the undo deletes no live role.
        for name in recover.WSTACK_ROLES:
            for change, message in (('policy', 'differs from the reviewed text: ' + name),
                                    ('role', 'role differs: ' + name), ('selector', 'role differs: ' + name),
                                    ('account', 'role differs: ' + name),
                                    ('another', 'roles other than the reviewed ones')):
                with self.subTest(role=name, change=change), tempfile.TemporaryDirectory() as directory:
                    api = KubeAPI(mounted=True)
                    live = {'ztd-m3-' + r: recover.kube_role(r) for r in recover.KUBE_ACCOUNTS}
                    api.roles.update(live)
                    api.roles[name] = recover.wstack_role(name)
                    if change == 'policy':
                        api.wstack_policies[name] += 'path "transit/sign/another" {\n  capabilities = ["update"]\n}\n'
                    elif change == 'role':
                        api.roles[name]['token_policies'] = ['root']
                    elif change == 'selector':
                        api.roles[name][recover.NAMESPACE_SELECTOR] = '{"matchLabels":{"any":"thing"}}'
                    elif change == 'account':
                        api.roles[name]['bound_service_account_names'] = recover.WSTACK_ROLES[name] + ['another']
                    else:
                        api.roles['another-role'] = recover.wstack_role(name)
                    p = self.provision(api, directory)
                    with self.assertRaisesRegex(RuntimeError, message):
                        p.configure_kubernetes_auth()
                    p.cleanup()
                    self.assertFalse([c for c in api.calls if c[1].startswith('auth/kubernetes/role/') and c[0] != 'GET'])
                    self.assertEqual({k: api.roles[k] for k in live}, live)


class WStackAPI:
    """An OpenBao that holds what the W-Stack mode reads and writes: policies, the roles, keys,
    tokens by accessor, the list's state. fail: (method, path) whose write takes effect and then
    raises, as a write whose answer is lost does."""
    def __init__(self, **changes):
        texts = recover.wstack_policies()
        self.store_policy, self.policies, self.roles, self.store_role = texts['store-before'], {}, {}, True
        self.wallet_key = dict(WStackTests.good_key)
        self.keys, self.kubernetes, self.list_state, self.tokens, self.values = {}, True, True, {}, {}
        self.paths = {}  # accessor -> the path that issued the token (default: create-orphan)
        self.metas = {}  # accessor -> the lookup's meta (a Kubernetes login's role)
        self.gone = {}  # accessor -> 400 (expired since the list) or 403 (its token entry is gone)
        self.other_roles = {}  # Kubernetes auth roles beside the store's, the connector's and the mode's
        self.logins_while_role = False  # each service's pod logs in again at every listing while its role is there
        self.writes, self.fail, self.count = [], None, 0
        self.sticky = set()  # accessors whose revocation answers but does not take effect
        self.active = None  # the install ID of the claim (KV), or None
        for name, value in changes.items():
            setattr(self, name, value)

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        status, body = self.answer(method, path, data)
        if method != 'GET' and not path.startswith(('auth/token/lookup', 'sys/capabilities')):
            self.writes.append((method, path))
        if (method, path) == self.fail:
            raise OSError('injected lost answer')
        if status not in accepted:
            raise RuntimeError(method + ' ' + path + ': HTTP ' + str(status))
        return status, body

    def pods_log_in(self):
        """The services' pods, each logging in through its role whenever it can."""
        for name in self.roles if self.logins_while_role else ():
            self.count += 1
            login = 'login-' + str(self.count)
            self.tokens[login], self.paths[login] = ['default', name], 'auth/kubernetes/login'
            self.metas[login] = {'role': name}

    def answer(self, method, path, data):
        if path == 'sys/policies/acl/' + recover.STORE_POLICY:
            if method == 'PUT':
                self.store_policy = data['policy']
            return 200, {'data': {'policy': self.store_policy}}
        if path.startswith('sys/policies/acl/'):
            name = path.rsplit('/', 1)[1]
            if method == 'PUT':
                self.policies[name] = data['policy']
            elif method == 'DELETE':
                self.policies.pop(name, None)
                return 204, {}
            return (200, {'data': {'policy': self.policies[name]}}) if name in self.policies else (404, {})
        if path == 'sys/auth':
            return 200, {'data': {'kubernetes/': {'type': 'kubernetes'}} if self.kubernetes else {}}
        if path == 'auth/kubernetes/role?list=true':
            keys = ['ztd-m3-connector'] + ([recover.STORE_POLICY] if self.store_role else []) \
                + list(self.roles) + list(self.other_roles)
            return 200, {'data': {'keys': keys}}
        if path == 'auth/kubernetes/role/' + recover.STORE_POLICY:
            if not self.store_role:
                return 404, {}
            return 200, {'data': recover.kube_role('token-store') if self.store_role is True else self.store_role}
        if path == 'auth/kubernetes/role/ztd-m3-connector':
            return 200, {'data': recover.kube_role('connector')}
        if path.startswith('auth/kubernetes/role/') and path.rsplit('/', 1)[1] in self.other_roles:
            return 200, {'data': self.other_roles[path.rsplit('/', 1)[1]]}
        if path.startswith('auth/kubernetes/role/'):
            name = path.rsplit('/', 1)[1]
            if method == 'POST':
                self.roles[name] = dict(data)
            elif method == 'DELETE':
                self.pods_log_in()  # the last moment one can
                self.roles.pop(name, None)
                return 204, {}
            return (200, {'data': self.roles[name]}) if name in self.roles else (404, {})
        if path == recover.WALLET_MOUNTS[0] + '/keys/' + recover.WALLET_KEY:
            return (200, {'data': self.wallet_key}) if self.wallet_key else (400, {})
        if path.startswith('transit/keys/'):
            key = path.split('/')[2]
            if path.endswith('/config'):
                self.keys[key] = dict(self.keys[key], deletion_allowed=True)
                return 204, {}
            if method == 'POST':
                self.keys[key] = dict(WStackTests.good_key)
            elif method == 'DELETE':
                self.keys.pop(key)
                return 204, {}
            return (200, {'data': self.keys[key]}) if key in self.keys else (404, {})
        if path == 'secret/data/' + recover.WSTACK_ACTIVE:
            if method == 'POST':
                if self.active is not None and data['options'].get('cas') == 0:
                    return 400, {'errors': ['check-and-set parameter did not match the current version']}
                self.active = data['data']['install']
                return 200, {}
            return (200, {'data': {'data': {'install': self.active}}}) if self.active else (404, {})
        if path == 'secret/metadata/' + recover.WSTACK_ACTIVE:
            if method == 'DELETE':
                self.active = None
            return 204, {}
        if path == 'secret/metadata/' + recover.WSTACK_LIST_STATE:
            if method == 'DELETE':
                self.list_state = False
                return 204, {}
            return (200, {}) if self.list_state else (404, {})
        if path == 'auth/token/create-orphan':
            self.count += 1
            accessor, token = 'accessor-' + str(self.count), 'token-' + str(self.count)
            self.tokens[accessor], self.values[token] = list(data['policies']), accessor
            return 200, {'auth': {'client_token': token, 'accessor': accessor}}
        if path == 'auth/token/accessors?list=true':
            self.pods_log_in()
            return 200, {'data': {'keys': list(self.tokens) + list(self.gone)}}
        if path == 'auth/token/lookup-accessor':
            if data['accessor'] in self.gone:
                return self.gone[data['accessor']], {}
            policies = self.tokens.get(data['accessor'])
            path = self.paths.get(data['accessor'], 'auth/token/create-orphan')
            meta = self.metas.get(data['accessor'])
            return (200, {'data': {'policies': policies, 'path': path, 'meta': meta}}) if policies else (400, {})
        if path == 'auth/token/revoke-accessor':
            if data['accessor'] not in self.sticky:
                self.tokens.pop(data['accessor'], None)
            return 204, {}
        if path == 'auth/token/lookup-self':
            return 403, {}
        return 204, {}


INSTALL_ID = '0123456789abcdef' * 2


def installed_state():
    texts = recover.wstack_policies()
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    return {'wstackInstallId': INSTALL_ID, 'storePolicyBefore': texts['store-before'], 'storePolicyInstalledSHA256': sha(texts['store']),
        'policySHA256': {name: sha(texts[name]) for name in recover.WSTACK_POLICY_FILES}}


# What a store login through its own role looks up as.
STORE_LOGIN = {'role': recover.STORE_POLICY, 'service_account_name': 'ztd-token-store',
    'service_account_namespace': 'ztd-m3-b'}


def reviewed_roles():
    return {name: recover.wstack_role(name) for name in recover.WSTACK_ROLES}


def installed_api(**changes):
    """What an install leaves: the replaced text, the three policies and roles, a login of each, the list."""
    texts = recover.wstack_policies()
    return WStackAPI(**{**dict(store_policy=texts['store'], roles=reviewed_roles(), active=INSTALL_ID,
        policies={name: texts[name] for name in recover.WSTACK_POLICY_FILES},
        tokens={'of-' + name: ['default', name] for name in recover.WSTACK_ROLES},
        paths={'of-' + name: 'auth/kubernetes/login' for name in recover.WSTACK_ROLES},
        metas={'of-' + name: {'role': name} for name in recover.WSTACK_ROLES}), **changes})


class WStackTests(unittest.TestCase):
    good_key = {'type': 'ecdsa-p256', 'exportable': False, 'allow_plaintext_backup': False, 'imported_key': False,
        'deletion_allowed': False, 'latest_version': 1, 'min_encryption_version': 0, 'keys': {'1': {}}}

    def provision(self, api, directory, **kw):
        p = recover.Provision(api, 'test-share', Path(directory), Record(), **kw)
        p.root = 'test-only'
        return p

    def test_the_policy_files_are_the_reviewed_texts_and_the_store_gains_only_the_wallet_key(self):
        texts = recover.wstack_policies()
        self.assertEqual(set(texts), set(recover.WSTACK_POLICY_FILES) | {'store-before', 'store'})
        def blocks(text):
            rules = [line for line in text.splitlines() if line and not line.startswith('#')]
            out = {}
            for opening, capabilities, closing in zip(rules[0::3], rules[1::3], rules[2::3]):
                self.assertEqual(closing, '}')
                out[opening.split('"')[1]] = capabilities.strip()
            return out
        wallet = recover.WALLET_MOUNTS[0] + '/keys/' + recover.WALLET_KEY
        sign = recover.WALLET_MOUNTS[0] + '/sign/' + recover.WALLET_KEY
        before, after = blocks(texts['store-before']), blocks(texts['store'])
        self.assertEqual(after, {**before, wallet: 'capabilities = ["read"]', sign: 'capabilities = ["update"]'})
        issuer = recover.WSTACK_KEYS[0]
        self.assertEqual(blocks(texts['ztd-status-list']), {'transit/keys/' + issuer: 'capabilities = ["read"]',
            'transit/sign/' + issuer: 'capabilities = ["update"]',
            'secret/data/' + recover.WSTACK_LIST_STATE: 'capabilities = ["create", "read", "update"]'})
        self.assertEqual(blocks(texts['ztd-seed-credential'])[wallet], 'capabilities = ["read"]')
        self.assertNotIn(sign, blocks(texts['ztd-seed-credential']))
        self.assertFalse(any(path.startswith(recover.WALLET_MOUNTS[0]) for name in ('ztd-status-list', 'ztd-verification-service')
            for path in blocks(texts[name])))

    def test_nothing_is_written_when_a_check_before_the_first_write_fails(self):
        texts = recover.wstack_policies()
        for changes, message in (
                ({'store_policy': 'path "x" {}'}, 'not the reviewed M3 text'),
                ({'store_policy': texts['store']}, 'not the reviewed M3 text'),
                ({'policies': {'ztd-seed-credential': 'path "x" {}'}}, 'refusing pre-existing policy: ztd-seed-credential'),
                ({'kubernetes': False}, 'Kubernetes auth is not enabled'),
                ({'tokens': {'stray': ['ztd-status-list']}}, 'refusing pre-existing tokens that name a W-Stack policy'),
                ({'tokens': {'mixed': ['default', 'ztd-status-list']}}, 'refusing pre-existing tokens that name a W-Stack'),
                ({'tokens': {'verifier': ['ztd-verification-service']}}, 'refusing pre-existing tokens that name a W-Stack'),
                ({'tokens': {'file': ['default', recover.STORE_POLICY]}}, "other than a login of its role"),
                ({'tokens': {'x': ['default', recover.STORE_POLICY]}, 'paths': {'x': 'auth/approle/login'}},
                    "other than a login of its role"),
                ({'tokens': {'x': ['default', recover.STORE_POLICY]}, 'paths': {'x': 'auth/kubernetes/login'},
                    'metas': {'x': {'role': 'another-role'}}}, "other than a login of its role"),
                *(({'roles': {name: {}}}, 'refusing pre-existing Kubernetes auth role: ' + name) for name in recover.WSTACK_ROLES),
                ({'store_role': False}, "the store's Kubernetes auth role is missing"),
                ({'store_role': dict(recover.kube_role('token-store'), bound_service_account_names=['*'])},
                    "the store's Kubernetes auth role is missing or differs"),
                ({'store_role': dict(recover.kube_role('token-store'),
                    bound_service_account_namespace_selector='{"matchLabels":{"any":"thing"}}')},
                    "the store's Kubernetes auth role is missing or differs"),
                ({'tokens': {'x': ['default', recover.STORE_POLICY]}, 'paths': {'x': 'auth/kubernetes/login'},
                    'metas': {'x': dict(STORE_LOGIN, service_account_namespace='elsewhere')}},
                    "other than a login of its role"),
                ({'tokens': {'x': ['default', recover.STORE_POLICY]}, 'paths': {'x': 'auth/kubernetes/login'},
                    'metas': {'x': dict(STORE_LOGIN, service_account_name='another-account')}},
                    "other than a login of its role"),
                ({'other_roles': {'extra': {'token_policies': ['ztd-status-list']}}}, 'a Kubernetes auth role names'),
                ({'other_roles': {'extra': {'token_policies': ['default', recover.STORE_POLICY]}}},
                    'a Kubernetes auth role names'),
                ({'wallet_key': None}, "the wallet's key is missing"),
                ({'wallet_key': dict(self.good_key, exportable=True)}, "not one the store's holder accepts"),
                ({'keys': {'verification-service-outcome': dict(self.good_key, exportable=True)}}, 'differs from the reviewed'),
                ({'keys': {'demonstrator-issuer': dict(self.good_key, imported_key=True)}}, 'differs from the reviewed'),
                ({'keys': {'demonstrator-issuer': dict(self.good_key, deletion_allowed=True)}}, 'differs from the reviewed'),
                ({'keys': {'demonstrator-issuer': dict(self.good_key, allow_plaintext_backup=True)}}, 'differs from the reviewed'),
                ({'keys': {'demonstrator-issuer': dict(self.good_key, min_encryption_version=2)}}, 'differs from the reviewed'),
                ({'keys': {'demonstrator-issuer': dict(self.good_key, type='rsa-2048')}}, 'differs from the reviewed')):
            with self.subTest(message=message, changes=changes), tempfile.TemporaryDirectory() as directory:
                api = WStackAPI(**changes)
                p = self.provision(api, directory, wstack=True)
                with self.assertRaisesRegex(RuntimeError, message):
                    p.wstack_presentation()
                self.assertEqual(api.writes, [])
                self.assertFalse(p.store_policy_replaced)

    def verified(self):
        return patch.object(recover.Provision, 'verify_wstack_objects', lambda self: None)

    def undone(self, api):
        self.assertEqual(api.store_policy, recover.wstack_policies()['store-before'])
        self.assertEqual((api.policies, api.roles), ({}, {}))

    def test_a_failure_puts_the_store_text_back_and_undoes_all(self):
        with tempfile.TemporaryDirectory() as directory:
            # A login of the store's role is not the mode's; accessors whose lookup answers 400 or 403
            # are no live tokens.
            others = {'login': ['default', recover.STORE_POLICY]}
            api = WStackAPI(keys={'demonstrator-issuer': dict(self.good_key)},
                fail=('PUT', 'sys/policies/acl/' + recover.STORE_POLICY),
                tokens=dict(others), paths={'login': 'auth/kubernetes/login'},
                metas={'login': dict(STORE_LOGIN)}, gone={'expired': 400, 'dangling': 403})
            p = self.provision(api, directory, wstack=True)
            with self.assertRaisesRegex(OSError, 'injected lost answer'):
                p.wstack_presentation()
            self.assertEqual(api.store_policy, recover.wstack_policies()['store'])  # it took effect
            api.fail = None
            api.writes.clear()
            p.cleanup()
            self.assertEqual(api.writes[0], ('PUT', 'sys/policies/acl/' + recover.STORE_POLICY))
            self.assertEqual(api.tokens, others)
            self.undone(api)
            # Both stay: the one that was there and the one the run made.
            self.assertEqual(set(api.keys), set(recover.WSTACK_KEYS))
            self.assertFalse([write for write in api.writes if write[1].startswith('transit/keys/')])
            self.assertIsNone(p.root)
            state = json.loads((Path(directory) / 'revocation.json').read_text())
            self.assertEqual((state['wstackKeysAttempted'], state['kubernetesRoles'], state['storePolicyReplaced']),
                (['verification-service-outcome'], [], False))

    def test_a_write_that_took_effect_without_an_answer_is_undone(self):
        # But a key stays: it may be another operation's, or have signed.
        for fail, kept in ((('PUT', 'sys/policies/acl/ztd-seed-credential'), set(recover.WSTACK_KEYS)),
                           (('POST', 'transit/keys/demonstrator-issuer'), {'demonstrator-issuer'}),
                           *((('POST', 'auth/kubernetes/role/' + name), set(recover.WSTACK_KEYS))
                             for name in recover.WSTACK_ROLES)):
            with self.subTest(fail), tempfile.TemporaryDirectory() as directory:
                api = WStackAPI(fail=fail)
                p = self.provision(api, directory, wstack=True)
                with self.assertRaises(OSError):
                    p.wstack_presentation()
                api.fail = None
                p.cleanup()
                self.undone(api)
                self.assertEqual(set(api.keys), kept)

    def test_logins_a_role_let_in_are_revoked_even_when_its_write_answered_nothing(self):
        for name in recover.WSTACK_ROLES:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                api = WStackAPI(fail=('POST', 'auth/kubernetes/role/' + name), logins_while_role=True)
                p = self.provision(api, directory, wstack=True)
                with self.assertRaises(OSError):
                    p.wstack_presentation()
                api.fail = None
                api.call('GET', 'auth/token/accessors?list=true')  # the pods logged in meanwhile
                self.assertTrue(api.tokens)
                p.cleanup()
                self.assertEqual((api.roles, api.tokens, set(api.keys)), ({}, {}, set(recover.WSTACK_KEYS)))

    def test_the_roles_are_read_back_as_reviewed(self):
        self.assertEqual(recover.wstack_role('ztd-status-list')['bound_service_account_names'],
            ['status-list', 'status-list-init'])
        for name in recover.WSTACK_ROLES:
            for change in (None, {recover.NAMESPACE_SELECTOR: '{"matchLabels":{"any":"thing"}}'},
                           {'bound_service_account_names': ['*']}, {'audience': ''}, {'token_ttl': 7200}):
                with self.subTest(role=name, change=change), tempfile.TemporaryDirectory() as directory, \
                        patch.object(recover.Provision, 'probe_capabilities', lambda *args: 0):
                    api = installed_api(keys={key: dict(self.good_key) for key in recover.WSTACK_KEYS})
                    p = self.provision(api, directory, wstack=True)
                    if change is None:
                        p.verify_wstack_objects()
                        continue
                    api.roles[name].update(change)
                    with self.assertRaisesRegex(RuntimeError, 'role differs: ' + name):
                        p.verify_wstack_objects()

    def test_each_policy_is_probed_and_signs_with_its_own_key_only(self):
        seen = {}
        def probe(self, policy, allowed, denied, key=None):
            seen[policy] = key
            return len(allowed) + len(denied)
        with tempfile.TemporaryDirectory() as directory, patch.object(recover.Provision, 'probe_capabilities', probe):
            api = installed_api(keys={key: dict(self.good_key) for key in recover.WSTACK_KEYS})
            self.provision(api, directory, wstack=True).verify_wstack_objects()
        self.assertEqual(seen, {'ztd-status-list': 'demonstrator-issuer', 'ztd-seed-credential': 'demonstrator-issuer',
            'ztd-verification-service': 'verification-service-outcome', recover.STORE_POLICY: None})
        # A key a policy is probed to sign with is one it allows.
        for policy, key in seen.items():
            if key:
                self.assertEqual(recover.wstack_capabilities()[policy][0]['transit/sign/' + key], {'update'})

    def test_a_failed_login_check_undoes_the_install_and_keeps_the_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI()
            def refuse():
                # A service's account logged in through its new role meanwhile.
                api.tokens['a-login'] = ['default', 'ztd-status-list']
                api.paths['a-login'] = 'auth/kubernetes/login'
                api.metas['a-login'] = {'role': 'ztd-status-list'}
                raise RuntimeError('injected login failure')
            p = self.provision(api, directory, wstack=True, check_logins=refuse)
            with self.verified(), self.assertRaisesRegex(RuntimeError, 'injected login failure'):
                p.wstack_presentation()
            self.assertFalse(p.success)
            p.cleanup()
            self.undone(api)
            self.assertEqual((api.tokens, set(api.keys)), ({}, set(recover.WSTACK_KEYS)))
            self.assertNotIn(('POST', 'transit/keys/demonstrator-issuer/config'), api.writes)
            state = json.loads((Path(directory) / 'revocation.json').read_text())
            self.assertEqual(state['wstackKeysAttempted'], list(recover.WSTACK_KEYS))
            # A later install keeps them.
            again = self.provision(api, Path(directory) / 'again', wstack=True)
            with self.verified():
                again.wstack_presentation()
            self.assertEqual(again.wstack_keys, [])

    def test_an_install_issues_no_token(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI()
            p = self.provision(api, directory, wstack=True)
            with self.verified():
                p.wstack_presentation()
            self.assertEqual((api.tokens, api.roles), ({}, reviewed_roles()))

    def test_an_install_s_own_state_drives_its_back_out(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI()
            p = self.provision(api, Path(directory) / 'install', wstack=True)
            with self.verified():
                p.wstack_presentation()
            p.success = True
            p.cleanup()
            state = json.loads((Path(directory) / 'install' / 'revocation.json').read_text())
            self.assertIsNone(recover.back_out_problem(state))
            back = self.provision(api, Path(directory) / 'back-out', back_out=state)
            back.wstack_back_out()
            self.assertEqual((api.policies, api.roles, api.tokens), ({}, {}, {}))
            self.assertEqual(api.store_policy, recover.wstack_policies()['store-before'])
            self.assertEqual(set(api.keys), set(recover.WSTACK_KEYS))

    def test_the_back_out_takes_away_what_the_install_made_and_keeps_the_keys_and_the_list(self):
        with tempfile.TemporaryDirectory() as directory:
            keys = {key: dict(self.good_key) for key in recover.WSTACK_KEYS}
            # The services' pods log in again at every listing while their roles are there: the logins
            # are listed and revoked once the roles are closed, and none is left.
            api = installed_api(keys=keys, gone={'expired': 400, 'dangling': 403}, logins_while_role=True)
            others = {'store': ['default', recover.STORE_POLICY]}
            api.tokens.update(others)
            p = self.provision(api, directory, back_out=installed_state())
            p.wstack_back_out()
            self.assertEqual(api.writes[:4], [('DELETE', 'auth/kubernetes/role/' + name) for name in recover.WSTACK_ROLES]
                + [('POST', 'auth/token/revoke-accessor')])
            self.assertEqual(api.store_policy, recover.wstack_policies()['store-before'])
            self.assertEqual((api.policies, api.roles), ({}, {}))
            self.assertEqual(api.tokens, others)
            self.assertIsNone(api.active)
            self.assertEqual(set(api.keys), set(recover.WSTACK_KEYS))
            self.assertTrue(api.list_state)
            self.assertNotIn(('DELETE', 'secret/metadata/' + recover.WSTACK_LIST_STATE), api.writes)
            self.assertIn('wstack-presentation-backed-out', p.record.steps)

    def test_a_back_out_stopped_half_way_is_run_again_and_passes_over_what_went(self):
        with tempfile.TemporaryDirectory() as directory:
            texts = recover.wstack_policies()
            api = installed_api()
            # The store's text is back; one role, its login and one policy are gone.
            api.store_policy = texts['store-before']
            del api.roles['ztd-status-list']
            del api.policies['ztd-status-list']
            del api.tokens['of-ztd-status-list']
            p = self.provision(api, directory, back_out=installed_state())
            p.wstack_back_out()
            self.assertEqual((api.policies, api.roles, api.tokens), ({}, {}, {}))
            self.assertNotIn(('PUT', 'sys/policies/acl/' + recover.STORE_POLICY), api.writes)
            self.assertNotIn(('DELETE', 'auth/kubernetes/role/ztd-status-list'), api.writes)
            # Run again once it ended: the claim went with it, nothing is left, and nothing is touched.
            api.writes.clear()
            again = self.provision(api, Path(directory) / 'again', back_out=installed_state())
            again.wstack_back_out()
            self.assertEqual(api.writes, [])
            self.assertIn('wstack-presentation-already-backed-out', again.record.steps)

    def test_a_back_out_cut_short_after_releasing_its_claim_is_run_again(self):
        with tempfile.TemporaryDirectory() as directory:
            api = installed_api()
            p = self.provision(api, directory, back_out=installed_state())
            record = p.record.event
            p.record.event = lambda name, **fields: (_ for _ in ()).throw(OSError('disk full')) \
                if name == 'wstack-presentation-backed-out' else record(name, **fields)
            with self.assertRaises(OSError):
                p.wstack_back_out()
            self.assertIsNone(api.active)
            p.record.event = record
            api.writes.clear()
            p.wstack_back_out()
            self.assertEqual(api.writes, [])
            self.assertIn('wstack-presentation-already-backed-out', p.record.steps)

    def test_a_token_still_valid_after_the_back_out_fails_its_read_back(self):
        with tempfile.TemporaryDirectory() as directory:
            api = installed_api(sticky={'of-ztd-status-list'})
            p = self.provision(api, directory, back_out=installed_state())
            with self.assertRaisesRegex(RuntimeError, 'still valid'):
                p.wstack_back_out()

    def test_one_failed_restore_of_the_store_text_is_tried_again_before_the_administrator_goes(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI()
            before, answer, refusals = api.store_policy, api.answer, [500]
            def refusing(method, path, data):
                if (method, path) == ('PUT', 'sys/policies/acl/' + recover.STORE_POLICY) \
                        and data['policy'] == before and refusals:
                    return refusals.pop(), {}
                return answer(method, path, data)
            api.answer = refusing
            def refuse():
                raise RuntimeError('injected login failure')
            p = self.provision(api, directory, wstack=True, check_logins=refuse)
            with self.verified(), self.assertRaisesRegex(RuntimeError, 'injected login failure'):
                p.wstack_presentation()
            p.cleanup()
            self.assertEqual((api.store_policy, refusals, p.root), (before, [], None))

    def test_a_back_out_leaves_a_login_of_an_earlier_role_of_the_same_name(self):
        with tempfile.TemporaryDirectory() as directory:
            api = installed_api()
            api.tokens['earlier'], api.paths['earlier'] = ['default', 'another-policy'], 'auth/kubernetes/login'
            api.metas['earlier'] = {'role': 'ztd-status-list'}
            self.provision(api, directory, back_out=installed_state()).wstack_back_out()
            self.assertIn('earlier', api.tokens)

    def test_a_back_out_refuses_before_its_first_write_what_the_install_did_not_make(self):
        for change, message in (('login', 'no role of the install let in'), ({'token_bound_cidrs': ['192.0.2.0/24']}, 'the role differs'),
                                ({'token_type': 'batch'}, 'the role differs')):
            with self.subTest(change), tempfile.TemporaryDirectory() as directory:
                api = installed_api()
                if change == 'login':  # the name of one role, the policy of another
                    api.tokens['mixed'], api.paths['mixed'] = ['default', 'ztd-seed-credential'], 'auth/kubernetes/login'
                    api.metas['mixed'] = {'role': 'ztd-status-list'}
                else:
                    api.roles['ztd-status-list'].update(change)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.provision(api, directory, back_out=installed_state()).wstack_back_out()
                self.assertEqual(api.writes, [])

    def test_a_second_cleanup_sweeps_the_logins_while_a_role_was_left(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI(logins_while_role=True)
            # The role's DELETE and the administrator's revocation fail once: the administrator is
            # still there for a second cleanup.
            refusals = {('DELETE', 'auth/kubernetes/role/ztd-status-list'), ('POST', 'auth/token/revoke-self')}
            answer = api.answer
            def refusing(method, path, data):
                if (method, path) in refusals:
                    refusals.discard((method, path))
                    return 500, {}
                return answer(method, path, data)
            api.answer = refusing
            def refuse():
                raise RuntimeError('injected login failure')
            p = self.provision(api, directory, wstack=True, check_logins=refuse)
            with self.verified(), self.assertRaisesRegex(RuntimeError, 'injected login failure'):
                p.wstack_presentation()
            with self.assertRaises(RuntimeError):
                p.cleanup()
            self.assertTrue(p.wstack_roles_attempted)
            self.assertEqual(set(api.roles), {'ztd-status-list'})
            self.assertIsNotNone(p.root)
            p.cleanup()
            self.assertFalse(p.wstack_roles_attempted)
            self.assertEqual((api.roles, api.tokens), ({}, {}))

    def test_a_back_out_from_an_earlier_install_leaves_a_later_one_that_stopped_alone(self):
        # Install A, backed out; install B stops after its roles and policies, at its probes, and
        # its cleanup fails too. A's state reads the same objects, but B holds the claim.
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            api = WStackAPI()
            a = self.provision(api, d / 'a', wstack=True)
            with self.verified():
                a.wstack_presentation()
            a.success = True
            a.cleanup()
            a_state = json.loads((d / 'a' / 'revocation.json').read_text())
            back = self.provision(api, d / 'a-back', back_out=a_state)
            back.wstack_back_out()
            self.assertIsNone(api.active)
            answer = api.answer
            api.answer = lambda method, path, data: (500, {}) if path == 'auth/token/create-orphan' \
                else answer(method, path, data)
            b = self.provision(api, d / 'b', wstack=True)
            with self.assertRaisesRegex(RuntimeError, 'HTTP 500'):
                b.wstack_presentation()
            api.answer = answer
            self.assertEqual(set(api.policies), set(recover.WSTACK_POLICY_FILES))
            api.writes.clear()
            stale = self.provision(api, d / 'a-again', back_out=a_state)
            with self.assertRaisesRegex(RuntimeError, 'held by another install'):
                stale.wstack_back_out()
            self.assertEqual(api.writes, [])
            self.assertEqual(set(api.policies), set(recover.WSTACK_POLICY_FILES))
            b_state = json.loads((d / 'b' / 'revocation.json').read_text())
            mine = self.provision(api, d / 'b-back', back_out=b_state)
            mine.wstack_back_out()
            self.assertEqual((api.policies, api.roles, api.tokens, api.active), ({}, {}, {}, None))

    def test_an_install_is_refused_while_another_holds_the_claim_and_leaves_it(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI(active='f' * 32)
            p = self.provision(api, directory, wstack=True)
            with self.assertRaisesRegex(RuntimeError, 'another W-Stack install holds'):
                p.wstack_presentation()
            self.assertEqual([w for w in api.writes if w[1] != 'secret/data/' + recover.WSTACK_ACTIVE], [])
            p.cleanup()
            self.assertEqual(api.active, 'f' * 32)

    def test_a_claim_whose_answer_failed_is_released_only_if_it_is_this_installs(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WStackAPI(active='f' * 32)
            p = self.provision(api, directory, wstack=True)
            answer = api.answer
            api.answer = lambda method, path, data: (500, {}) if method == 'POST' \
                and path == 'secret/data/' + recover.WSTACK_ACTIVE else answer(method, path, data)
            with self.assertRaisesRegex(RuntimeError, 'HTTP 500'):
                p.wstack_presentation()
            api.answer = answer
            p.cleanup()
            self.assertEqual(api.active, 'f' * 32)

    def test_a_failed_attempt_releases_its_claim_only_once_everything_else_went(self):
        def refuse():
            raise RuntimeError('injected login failure')
        for left in (None, ('DELETE', 'sys/policies/acl/ztd-status-list')):
            with self.subTest(left), tempfile.TemporaryDirectory() as directory:
                api = WStackAPI()
                p = self.provision(api, directory, wstack=True, check_logins=refuse)
                answer = api.answer
                api.answer = lambda method, path, data: (500, {}) if (method, path) == left else answer(method, path, data)
                with self.verified(), self.assertRaisesRegex(RuntimeError, 'injected login failure'):
                    p.wstack_presentation()
                self.assertIsNotNone(api.active)
                if left is None:
                    p.cleanup()
                    self.assertIsNone(api.active)
                else:
                    with self.assertRaises(RuntimeError):
                        p.cleanup()
                    self.assertEqual(api.active,
                        json.loads((Path(directory) / 'revocation.json').read_text())['wstackInstallId'])

    def test_a_back_out_with_no_claim_passes_only_when_nothing_of_the_install_is_left(self):
        texts = recover.wstack_policies()
        def left(api, thing):
            # Everything gone and the claim with it, but for one thing.
            api.active = None
            if thing != 'store':
                api.store_policy = texts['store-before']
            if thing != 'policy':
                api.policies.clear()
            else:
                api.policies = {'ztd-status-list': texts['ztd-status-list']}
            if thing != 'role':
                api.roles.clear()
            if thing != 'token':
                api.tokens.clear()
        for thing in ('store', 'policy', 'role', 'token', None):
            with self.subTest(thing=thing), tempfile.TemporaryDirectory() as directory:
                api = installed_api()
                p = self.provision(api, directory, back_out=installed_state())
                left(api, thing)
                if thing is None:
                    p.wstack_back_out()
                    self.assertIn('wstack-presentation-already-backed-out', p.record.steps)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'held by another install, or by none'):
                        p.wstack_back_out()
                self.assertEqual(api.writes, [])

    def test_a_back_out_with_no_claim_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            api = installed_api()
            api.active = None
            p = self.provision(api, directory, back_out=installed_state())
            # Only the store's text back is not enough: the roles and policies are still there.
            api.store_policy = recover.wstack_policies()['store-before']
            with self.assertRaisesRegex(RuntimeError, 'held by another install, or by none'):
                p.wstack_back_out()
            self.assertEqual(api.writes, [])

    def test_the_back_out_refuses_before_its_first_write(self):
        for change, message in (
                ('store_policy', 'neither the installed text nor the recorded one'),
                ('policy', 'differs from the text the install wrote'),
                ('role', 'role differs'),
                ('selector', 'role differs'),
                ('stray', 'that no role of the install let in'),
                ('mixed', 'that no role of the install let in'),
                ('verifier', 'that no role of the install let in'),
                ('other-login', 'that no role of the install let in'),
                ('orphan-meta', 'that no role of the install let in'),
                ('account', 'role differs')):
            with self.subTest(change), tempfile.TemporaryDirectory() as directory:
                api = installed_api()
                p = self.provision(api, directory, back_out=installed_state())
                if change == 'store_policy':
                    api.store_policy = 'path "x" {}'
                elif change == 'policy':
                    api.policies['ztd-status-list'] = 'path "x" {}'
                elif change == 'role':
                    api.roles['ztd-verification-service']['bound_service_account_names'] = ['*']
                elif change == 'selector':
                    api.roles['ztd-status-list'][recover.NAMESPACE_SELECTOR] = '{"matchLabels":{"any":"thing"}}'
                elif change == 'stray':
                    api.tokens['stray'] = ['ztd-status-list']
                elif change == 'mixed':
                    api.tokens['mixed'] = ['default', 'ztd-status-list']
                elif change == 'verifier':
                    api.tokens['verifier'] = ['ztd-verification-service']  # not a login of its role
                elif change == 'other-login':
                    # A Kubernetes login, of another role, naming a W-Stack policy.
                    api.tokens['other-login'], api.paths['other-login'] = ['ztd-status-list'], 'auth/kubernetes/login'
                    api.metas['other-login'] = {'role': 'another-role'}
                elif change == 'orphan-meta':
                    # Not a login, whatever its meta says.
                    api.tokens['orphan-meta'] = ['ztd-verification-service']
                    api.metas['orphan-meta'] = {'role': 'ztd-verification-service'}
                else:
                    api.roles['ztd-seed-credential']['bound_service_account_names'] = ['seed-credential', 'another']
                with self.assertRaisesRegex(RuntimeError, message):
                    p.wstack_back_out()
                self.assertEqual(api.writes, [])

    def test_an_install_state_that_cannot_drive_a_back_out_is_refused(self):
        good = installed_state()
        self.assertIsNone(recover.back_out_problem(good))
        for state in (None, [], {}, {**good, 'storePolicyBefore': 'path "*" { capabilities = ["sudo"] }'},
                      {**good, 'policySHA256': {}}, {**good, 'policySHA256': {**good['policySHA256'], 'ztd-status-list': 1}},
                      {k: v for k, v in good.items() if k != 'storePolicyInstalledSHA256'},
                      {k: v for k, v in good.items() if k != 'wstackInstallId'}, {**good, 'wstackInstallId': 'short'}):
            with self.subTest(state=state):
                self.assertIsNotNone(recover.back_out_problem(state))


class WalletAPI:
    """An OpenBao that holds what is written to it: engines, one policy, one orphan token."""
    def __init__(self, existing_mount=None, existing_policy=False, wrong_period=False, extra_capability=False):
        self.calls, self.mounts, self.policy, self.token = [], {}, None, None
        if existing_mount:
            self.mounts[existing_mount] = {'type': 'transit'}
        if existing_policy:
            self.policy = 'path "x" {}'
        self.wrong_period, self.extra_capability, self.revoked, self.renewals = wrong_period, extra_capability, [], 0
        # fail: {(method, path): error raised after the write is applied}; keys: {mount: [key names]}
        self.fail, self.keys = {}, {}

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        status, body = self.answer(method, path, data, token, accepted)
        if (method, path) in self.fail:
            raise self.fail[(method, path)]
        return status, body

    def answer(self, method, path, data, token, accepted):
        self.calls.append((method, path))
        if path.endswith('/keys?list=true'):
            names = self.keys.get(path[:-len('/keys?list=true')])
            return (200, {'data': {'keys': names}}) if names else (404, {})
        if path.startswith('sys/mounts/'):
            mount = path[len('sys/mounts/'):]
            if method == 'GET':
                return (200, {'data': self.mounts[mount]}) if mount in self.mounts else (400, {})
            if method == 'POST':
                self.mounts[mount] = data
                return 204, {}
            if method == 'DELETE':
                self.mounts.pop(mount, None)
                return 204, {}
        if path == 'sys/policies/acl/' + recover.WALLET_POLICY:
            if method == 'GET':
                return (200, {'data': {'policy': self.policy}}) if self.policy is not None else (404, {})
            if method == 'PUT':
                self.policy = data['policy']
                return 204, {}
            if method == 'DELETE':
                self.policy = None
                return 204, {}
        if path == 'auth/token/create-orphan':
            self.token = dict(data)
            return 200, {'auth': {'client_token': 'issued-token', 'accessor': 'issued-accessor', 'renewable': True}}
        if path == 'auth/token/lookup-self' and token == 'issued-token':
            return 200, {'data': {'policies': self.token['policies'], 'orphan': True, 'renewable': True,
                'period': 3600 if self.wrong_period else recover.WALLET_PERIOD_SECONDS, 'explicit_max_ttl': 0}}
        if path == 'sys/capabilities-self':
            caps = {}
            for item in data['paths']:
                if item.endswith('/keys/probe'):
                    caps[item] = ['create', 'list', 'read', 'update']
                elif item.endswith('/sign/probe') or item.endswith('/encrypt/probe') or item == 'auth/token/renew-self':
                    caps[item] = ['update']
                else:
                    caps[item] = ['read'] if self.extra_capability and item == 'auth/token/create' else ['deny']
            return 200, caps
        if path == 'auth/token/renew-self':
            self.renewals += 1
            return 200, {'auth': {'lease_duration': recover.WALLET_PERIOD_SECONDS}}
        if path == 'auth/token/revoke-accessor':
            self.revoked.append(data['accessor'])
            return 204, {}
        return (403 if accepted == (403,) else 200), {}


class WalletTests(unittest.TestCase):
    def provision(self, api, directory, store=None, check_stored=None):
        self.stored, self.removed = [], []
        p = recover.Provision(api, 'test-share', Path(directory), Record(), wallet=True,
            store=store or (lambda token, digest: self.stored.append((token, digest))),
            unstore=lambda: self.removed.append(True), check_stored=check_stored)
        p.root = 'test-only'
        return p

    def test_policy_file_is_the_reviewed_text_and_its_hash_is_sixteen_hex(self):
        text = recover.wallet_policy()
        self.assertNotIn('#', text)
        self.assertEqual(len(text.splitlines()), 25)
        for mount in recover.WALLET_MOUNTS:
            self.assertIn('path "' + mount + '/export/*" { capabilities = ["deny"] }', text)
        self.assertRegex(recover.wallet_policy_hash(), '^[0-9a-f]{16}$')
        self.assertEqual(recover.wallet_policy_hash(), hashlib.sha256(text.encode()).hexdigest()[:16])
        self.assertNotIn('\n', recover.wallet_policy_document())

    def test_policy_file_equals_what_the_chart_renders(self):
        # The chart's verification refuses a Secret whose hash is not its own, so the reviewed file
        # must be the chart's text. The chart with the service tokens is not on every branch.
        chart = Path(os.environ.get('M3_OPENBAO_CHART', recover.REPO / 'deployment/helm/ztd-openbao'))
        helpers = chart / 'templates/_helpers.tpl'
        if not helpers.exists() or 'ztd-openbao.servicePolicy' not in helpers.read_text():
            self.skipTest('this branch has no ztd-openbao.servicePolicy; set M3_OPENBAO_CHART to a chart that has it')
        body = helpers.read_text().split('{{- define "ztd-openbao.servicePolicy" -}}\n', 1)[1].split('\n{{- end }}', 1)[0]
        mount = recover.WALLET_MOUNTS[0]
        self.assertEqual(body.replace('{{ .mount }}', mount), recover.wallet_policy())

    def test_issues_engines_policy_token_and_secret_then_verifies_and_renews(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WalletAPI()
            p = self.provision(api, directory)
            p.wallet_service_token()
            self.assertEqual(sorted(api.mounts), sorted(recover.WALLET_MOUNTS))
            self.assertTrue(all(m == {'type': 'transit'} for m in api.mounts.values()))
            self.assertEqual(api.policy, recover.wallet_policy_document())
            self.assertEqual(api.token, {'policies': [recover.WALLET_POLICY], 'period': '768h',
                'display_name': recover.WALLET_POLICY, 'no_default_policy': True})
            self.assertEqual(self.stored, [('issued-token', recover.wallet_policy_hash())])
            self.assertEqual(api.renewals, 1)
            self.assertIn('wallet-service-token-verified-and-renewed', p.record.steps)
            # The token is in the Secret only: no file of the private directory holds it.
            for item in Path(directory).rglob('*'):
                if item.is_file():
                    self.assertNotIn('issued-token', item.read_text())

    def test_a_name_that_exists_is_refused_before_anything_is_created(self):
        for api in (WalletAPI(existing_mount=recover.WALLET_MOUNTS[1]), WalletAPI(existing_policy=True)):
            with tempfile.TemporaryDirectory() as directory:
                before = (dict(api.mounts), api.policy)
                p = self.provision(api, directory)
                with self.assertRaisesRegex(RuntimeError, 'refusing pre-existing'):
                    p.wallet_service_token()
                p.cleanup()
                self.assertEqual((api.mounts, api.policy), before)
                self.assertFalse(self.stored)
                self.assertFalse(any(m in ('POST', 'PUT') and not path.startswith('auth/token/revoke') for m, path in api.calls))

    def test_a_failed_store_revokes_the_token_and_removes_policy_and_engines(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WalletAPI()
            def refuse(token, digest):
                raise RuntimeError('injected store failure')
            p = self.provision(api, directory, store=refuse)
            with self.assertRaisesRegex(RuntimeError, 'injected store failure'):
                p.wallet_service_token()
            p.cleanup()
            self.assertEqual(api.revoked, ['issued-accessor'])
            self.assertIsNone(api.policy)
            self.assertEqual(api.mounts, {})
            # A store that fails may still have written: the removal is asked for all the same.
            self.assertEqual(self.removed, [True])
            self.assertIsNone(p.root)

    def test_a_secret_that_reads_back_wrong_undoes_the_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WalletAPI()
            def differs():
                raise RuntimeError('injected read-back failure')
            p = self.provision(api, directory, check_stored=differs)
            with self.assertRaisesRegex(RuntimeError, 'injected read-back failure'):
                p.wallet_service_token()
            self.assertFalse(p.success)
            p.cleanup()
            self.assertEqual(self.removed, [True])
            self.assertEqual(api.revoked, ['issued-accessor'])
            self.assertIsNone(api.policy)
            self.assertEqual(api.mounts, {})

    def test_create_counts_as_a_success_only_after_the_secret_read_back(self):
        for check, succeeds in ((lambda: None, True), (None, True), ('fails', False)):
            with tempfile.TemporaryDirectory() as directory:
                api = WalletAPI()
                api.mounts.update({'secret': {'type': 'kv', 'options': {'version': '2'}}, 'transit': {'type': 'transit'}})
                def differs():
                    raise RuntimeError('injected read-back failure')
                p = self.provision(api, directory, check_stored=differs if check == 'fails' else check)
                p.generate = lambda: None
                if succeeds:
                    p.create()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'injected read-back failure'):
                        p.create()
                self.assertEqual(p.success, succeeds)
                p.cleanup()
                self.assertEqual(sorted(api.mounts), sorted(['secret', 'transit'] + (list(recover.WALLET_MOUNTS) if succeeds else [])))
                self.assertEqual(self.removed, [] if succeeds else [True])

    def test_a_write_without_an_answer_is_undone_and_a_refused_write_is_not_recorded(self):
        second = ('POST', 'sys/mounts/' + recover.WALLET_MOUNTS[1])
        policy = ('PUT', 'sys/policies/acl/' + recover.WALLET_POLICY)
        for failing, error in ((second, TimeoutError()), (policy, TimeoutError()), (second, RuntimeError('POST refused'))):
            with tempfile.TemporaryDirectory() as directory:
                api = WalletAPI()
                api.fail[failing] = error
                p = self.provision(api, directory)
                with self.assertRaises(type(error)):
                    p.wallet_service_token()
                unanswered = isinstance(error, OSError)
                self.assertEqual(recover.WALLET_MOUNTS[1] in p.created_mounts, unanswered or failing == policy)
                self.assertEqual(recover.WALLET_POLICY in p.policies, unanswered and failing == policy)
                del api.fail[failing]
                if not unanswered:
                    del api.mounts[recover.WALLET_MOUNTS[1]]  # a refused write made nothing
                p.cleanup()
                self.assertEqual(api.mounts, {})
                self.assertIsNone(api.policy)
                self.assertIn('failed-attempt-undone', p.record.steps)

    def test_undo_leaves_an_engine_that_holds_a_key_and_the_state_file_says_what_is_left(self):
        with tempfile.TemporaryDirectory() as directory:
            api = WalletAPI(wrong_period=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'period'):
                p.wallet_service_token()
            api.keys[recover.WALLET_MOUNTS[0]] = ['wallet-zone-b']
            with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                p.cleanup()
            self.assertEqual(list(api.mounts), [recover.WALLET_MOUNTS[0]])
            state = json.loads((Path(directory) / 'revocation.json').read_text())
            self.assertEqual(state['createdMounts'], [recover.WALLET_MOUNTS[0]])
            self.assertEqual(state['createdPolicies'], [])
            self.assertEqual(state['tokenAccessors'], {})
            self.assertEqual((state['walletSecretStored'], state['walletSecretStoreAttempted']), (False, False))
            self.assertIsNone(p.root)

    def test_a_failed_verification_takes_the_secret_away_again(self):
        for api in (WalletAPI(wrong_period=True), WalletAPI(extra_capability=True)):
            with tempfile.TemporaryDirectory() as directory:
                p = self.provision(api, directory)
                with self.assertRaises(RuntimeError):
                    p.wallet_service_token()
                p.cleanup()
                self.assertEqual(self.removed, [True])
                self.assertEqual(api.revoked, ['issued-accessor'])
                self.assertEqual(api.mounts, {})


class PlanTests(unittest.TestCase):
    CONFIG = 'ui = false\nlistener "tcp" {\n  address = "[::]:8200"\n  tls_disable = 1\n}\nstorage "file" { path = "/openbao/data" }\n'

    def args(self, directory):
        return SimpleNamespace(plan=Path(directory) / 'plan', kubectl='kubectl', kubeconfig='config')

    def reads(self, config, uid=None):
        def command(argv, data=None):
            self.assertIn('get', argv)  # the plan reads and does nothing else
            if 'namespace' in argv:
                return json.dumps({'metadata': {'uid': uid or recover.UID}})
            if 'configmap' in argv:
                return json.dumps({'metadata': {'uid': 'cm-uid', 'resourceVersion': '42'}, 'data': {recover.CONFIG_FIELD: config}})
            raise AssertionError('unexpected command')
        return command

    def test_plan_is_what_a_run_checks_and_only_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            args, record = self.args(directory), Record()
            with patch.object(recover, 'run', self.reads(self.CONFIG)):
                recover.plan(args, record)
            manifest = json.loads((args.plan / 'manifest.json').read_text())
            enable = json.loads((args.plan / 'enable.patch.json').read_text())
            restore = json.loads((args.plan / 'restore.patch.json').read_text())
            # What Cluster.preflight reads from the plan.
            self.assertEqual(manifest['clusterUID'], recover.UID)
            self.assertEqual([enable[0]['value'], enable[1]['value'], enable[2]['value']], ['cm-uid', '42', self.CONFIG])
            for name, digest in manifest['patchFiles'].items():
                self.assertEqual(hashlib.sha256((args.plan / name).read_bytes()).hexdigest(), digest)
            temporary = enable[3]['value']
            self.assertEqual(manifest['beforeSHA256'], hashlib.sha256(self.CONFIG.encode()).hexdigest())
            self.assertEqual(manifest['temporarySHA256'], hashlib.sha256(temporary.encode()).hexdigest())
            self.assertEqual(temporary.count(recover.LISTENER_OPTION + ' = false'), 1)
            self.assertEqual(temporary.replace('\n ' + recover.LISTENER_OPTION + ' = false', ''), self.CONFIG)
            # The restore patch applies only to the temporary text and puts the original back.
            self.assertEqual([restore[1]['value'], restore[2]['value']], [temporary, self.CONFIG])
            self.assertEqual([op['op'] for op in enable], ['test', 'test', 'test', 'replace'])
            self.assertIn('plan-written', record.steps)

    def test_plan_refuses_another_cluster_an_open_endpoint_and_an_unexpected_listener(self):
        cases = [(self.CONFIG, 'another-cluster', 'identity mismatch'),
                 (self.CONFIG.replace('tls_disable', recover.LISTENER_OPTION + ' = false\n  tls_disable'), None, 'already names'),
                 (self.CONFIG.replace('listener "tcp" {', 'listener "unix" {'), None, 'exactly one TCP listener'),
                 (self.CONFIG + 'listener "tcp" {\n}\n', None, 'exactly one TCP listener')]
        for config, uid, message in cases:
            with tempfile.TemporaryDirectory() as directory:
                args = self.args(directory)
                with patch.object(recover, 'run', self.reads(config, uid)):
                    with self.assertRaisesRegex(RuntimeError, message):
                        recover.plan(args, Record())
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_a_plan_that_cannot_be_completed_leaves_no_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.args(directory)
            real = json.dumps
            def dumps(value, **options):
                if isinstance(value, dict) and 'patchFiles' in value:
                    raise OSError('injected write failure')
                return real(value, **options)
            with patch.object(recover, 'run', self.reads(self.CONFIG)), patch.object(recover.json, 'dumps', dumps):
                with self.assertRaises(OSError):
                    recover.plan(args, Record())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_a_run_refuses_a_manifest_that_differs_from_its_patches(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.args(directory)
            with patch.object(recover, 'run', self.reads(self.CONFIG)):
                recover.plan(args, Record())
                manifest = json.loads((args.plan / 'manifest.json').read_text())
                for field in ('beforeSHA256', 'temporarySHA256'):
                    (args.plan / 'manifest.json').write_text(json.dumps({**manifest, field: '0' * 64}))
                    obj = recover.Cluster(SimpleNamespace(plan=args.plan, kubectl='kubectl', kubeconfig='config'), Record())
                    with self.assertRaisesRegex(RuntimeError, 'manifest does not match its patches'):
                        obj.preflight()


class KubernetesAuthReadBackTests(unittest.TestCase):
    def test_an_m3_role_with_a_namespace_selector_is_not_as_reviewed(self):
        api = KubeAPI(mounted=True)
        api.roles.update({'ztd-m3-' + r: recover.kube_role(r) for r in recover.KUBE_ACCOUNTS})
        with tempfile.TemporaryDirectory() as directory:
            p = recover.Provision(api, 'test-share', Path(directory), Record(), kube_auth=True)
            p.root = 'test-only'
            p.verify_kubernetes_auth()
            api.roles['ztd-m3-token-store'][recover.NAMESPACE_SELECTOR] = '{"matchLabels":{"any":"thing"}}'
            with self.assertRaisesRegex(RuntimeError, 'role differs: ztd-m3-token-store'):
                p.verify_kubernetes_auth()


class CommandLineTests(unittest.TestCase):
    def script(self, *argv):
        return subprocess.run(['python3', str(PATH), *argv], capture_output=True, text=True)

    def test_modes_belong_to_run_and_an_existing_record_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as states:
            out = str(Path(directory) / 'out')
            bad_state = str(Path(states) / 'revocation.json')
            Path(bad_state).write_text(json.dumps({**installed_state(), 'storePolicyBefore': 'path "*" {}'}))
            for argv, message in (
                    (['plan', '--out', out, '--wallet-service-token'], 'is a mode of run'),
                    (['self-test', '--out', out, '--tokens-only'], 'is a mode of run'),
                    (['run', '--out', out, '--tokens-only', '--wallet-service-token'], 'are exclusive'),
                    (['run', '--out', out, '--wstack-presentation', '--wallet-service-token'], 'are exclusive'),
                    (['plan', '--out', out, '--wstack-presentation'], 'is a mode of run'),
                    (['run', '--out', out, '--wstack-back-out'], '--install-state goes with --wstack-back-out'),
                    (['run', '--out', out, '--wstack-presentation', '--install-state', directory],
                        '--install-state goes with --wstack-back-out'),
                    (['run', '--out', out, '--wstack-back-out', '--install-state', directory], 'cannot be read as JSON'),
                    (['run', '--out', out, '--wstack-back-out', '--install-state', bad_state],
                        'does not record the reviewed M3 text'),
                    (['plan', '--out', out], 'plan needs --plan'),
                    (['run', '--out', directory, '--wallet-service-token'], 'record directory already exists')):
                result = self.script(*argv)
                self.assertEqual(result.returncode, 2, argv)
                self.assertIn(message, result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])


class TransportTests(unittest.TestCase):
    def test_the_api_is_never_reached_through_a_proxy_of_the_environment(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"direct": true}')
            def log_message(self, *_):
                pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with patch.dict(os.environ, {'http_proxy': 'http://127.0.0.1:9', 'HTTP_PROXY': 'http://127.0.0.1:9', 'no_proxy': '', 'NO_PROXY': ''}):
                _, body = recover.API('http://127.0.0.1:' + str(server.server_port)).call('GET', 'sys/seal-status', token='test-only')
            self.assertEqual(body, {'direct': True})
        finally:
            server.shutdown()
            server.server_close()

    def test_only_this_scripts_own_messages_are_recorded(self):
        self.assertEqual(recover.safe(RuntimeError('refusing pre-existing engine: x')), 'refusing pre-existing engine: x')
        self.assertEqual(recover.safe(ValueError('Invalid header value private')), 'ValueError')


class WalletClusterTests(unittest.TestCase):
    def cluster(self):
        obj = recover.Cluster.__new__(recover.Cluster)
        obj.base, obj.record, obj.wallet_secret_uid = ['kubectl'], Record(), None
        obj.provision = SimpleNamespace(wallet_token='issued-token')
        return obj

    def test_secret_is_created_as_the_bootstrap_would_and_removed_by_its_uid(self):
        obj, seen = self.cluster(), []
        def command(argv, data=None):
            seen.append((argv, json.loads(data)))
            return 'secret-uid' if 'create' in argv else ''
        with patch.object(recover, 'run', command):
            obj.store_wallet('issued-token', 'abcdef0123456789')
            obj.unstore_wallet()
        (create, manifest), (delete, options) = seen
        self.assertEqual(create[1:4], ['create', '-f', '-'])
        self.assertEqual(manifest['metadata'], {'name': 'ztd-openbao-ocm-wallet', 'namespace': 'ztd-mgmt', 'labels': {
            'app.kubernetes.io/name': 'ztd-openbao-bootstrap', 'ztd.facis.io/service-token': 'ocm-wallet'}})
        self.assertEqual(manifest['stringData'], {'openbao-token': 'issued-token', 'policy-sha256': 'abcdef0123456789'})
        self.assertEqual(manifest['type'], 'Opaque')
        self.assertIn('/api/v1/namespaces/ztd-mgmt/secrets/ztd-openbao-ocm-wallet', delete)
        self.assertEqual(options['preconditions'], {'uid': 'secret-uid'})
        self.assertNotIn('issued-token', json.dumps(obj.record.events))

    def test_without_a_recorded_uid_only_a_secret_holding_the_issued_token_is_removed(self):
        import base64
        enc = lambda v: base64.b64encode(v.encode()).decode()
        secret = lambda token: json.dumps({'metadata': {'uid': 'found-uid'}, 'data': {'openbao-token': enc(token)}})
        for found, deleted in (('', False), (secret('other-token'), False), (secret('issued-token'), True)):
            obj, deletes = self.cluster(), []
            def command(argv, data=None):
                if 'delete' in argv:
                    deletes.append(json.loads(data))
                    return ''
                self.assertIn('--ignore-not-found', argv)
                return found
            with patch.object(recover, 'run', command):
                obj.unstore_wallet()
            self.assertEqual([d['preconditions'] for d in deletes], [{'uid': 'found-uid'}] if deleted else [])
            self.assertNotIn('issued-token', json.dumps(obj.record.events))

    def test_secret_read_back_must_hold_the_issued_token_and_the_hash(self):
        import base64
        enc = lambda v: base64.b64encode(v.encode()).decode()
        obj = self.cluster()
        good = {'openbao-token': enc('issued-token'), 'policy-sha256': enc(recover.wallet_policy_hash())}
        obj.get = lambda *_: {'data': good}
        obj.verify_wallet_secret()
        for bad in ({**good, 'openbao-token': enc('other')}, {**good, 'policy-sha256': enc('0' * 16)}, {**good, 'extra': enc('x')}):
            obj.get = lambda *_, bad=bad: {'data': bad}
            with self.assertRaises(RuntimeError):
                obj.verify_wallet_secret()


class ProbeAPI:
    """sys/capabilities-accessor answers caps; the probe token is created and revoked."""
    def __init__(self, caps):
        self.caps, self.calls = caps, []

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path, data))
        if path == 'auth/token/create-orphan':
            return 200, {'auth': {'accessor': 'probe-accessor', 'client_token': 'probe-token'}}
        if path == 'sys/capabilities-accessor':
            return 200, {'data': {path: self.caps.get(path, ['deny']) for path in data['paths']}}
        return 204, {}


class CapabilityProbeTests(unittest.TestCase):
    allowed, denied = {'transit/sign/demonstrator-issuer': {'update'}}, ['transit/sign/verification-service-outcome']

    def probe(self, caps, policy='ztd-status-list', key=None):
        with tempfile.TemporaryDirectory() as directory:
            api = ProbeAPI(caps)
            p = recover.Provision(api, 'test-share', Path(directory), Record())
            p.root = 'test-only'
            try:
                return p.probe_capabilities(policy, self.allowed, list(self.denied), key)
            finally:
                self.assertIn(('POST', 'auth/token/revoke-accessor', {'accessor': 'probe-accessor'}), api.calls)
                self.assertNotIn('probe:' + policy, p.accessors)
                create = next(data for _, path, data in api.calls if path == 'auth/token/create-orphan')
                self.assertIs(create['no_default_policy'], False)  # as a login of a role gets it

    def test_a_policy_is_held_to_exactly_what_it_may_and_may_not_do(self):
        self.assertEqual(self.probe({'transit/sign/demonstrator-issuer': ['update']}), 2)
        self.probe({'transit/sign/demonstrator-issuer': ['update']}, policy=recover.STORE_POLICY)
        for caps, message in (({}, 'lacks a capability'),
                ({'transit/sign/demonstrator-issuer': ['update', 'read']}, 'lacks a capability'),
                ({'transit/sign/demonstrator-issuer': ['update'], 'transit/sign/verification-service-outcome': ['update']},
                    'outside its review')):
            with self.subTest(caps), self.assertRaisesRegex(RuntimeError, message):
                self.probe(caps)

    def test_a_probe_signs_with_the_key_it_is_given_and_is_revoked_when_that_fails(self):
        caps, signed = {'transit/sign/demonstrator-issuer': ['update']}, []
        with patch.object(recover.Provision, 'sign_with', lambda self, token, key: signed.append((token, key))):
            self.probe(caps, key='demonstrator-issuer')
            self.probe(caps)
        self.assertEqual(signed, [('probe-token', 'demonstrator-issuer')])
        def fail(self, token, key):
            raise RuntimeError('the signature does not verify')
        with patch.object(recover.Provision, 'sign_with', fail), self.assertRaisesRegex(RuntimeError, 'does not verify'):
            self.probe(caps, key='demonstrator-issuer')


class WStackClusterTests(unittest.TestCase):
    def cluster(self):
        obj = recover.Cluster.__new__(recover.Cluster)
        obj.base, obj.record = ['kubectl'], Record()
        return obj

    def test_the_store_login_shows_the_wallet_key_as_installed_and_each_role_refuses_another_account(self):
        wallet = recover.WALLET_MOUNTS[0] + '/keys/' + recover.WALLET_KEY
        sign = recover.WALLET_MOUNTS[0] + '/sign/' + recover.WALLET_KEY
        have, lack = {wallet: ['read'], sign: ['update']}, {wallet: ['deny'], sign: ['deny']}
        # lets_in: the role that lets the store's account in.
        for installed, caps, lets_in, message in (
                (True, have, None, None), (False, lack, None, None),
                (True, lack, None, "rights on the wallet's key"), (False, have, None, "rights on the wallet's key"),
                *((True, have, name, 'let another ServiceAccount in: ' + name) for name in recover.WSTACK_ROLES)):
            calls = []
            def call(method, path, data=None, token=None, accepted=(200, 204)):
                calls.append((path, (data or {}).get('role'), token))
                if path == 'auth/kubernetes/login' and data['role'] in recover.WSTACK_ROLES:
                    return (200, {'auth': {'client_token': 'let-in'}}) if data['role'] == lets_in else (400, {})
                if path == 'auth/kubernetes/login':
                    return 200, {'auth': {'client_token': 'store-login'}}
                if path == 'sys/capabilities-self':
                    return 200, caps
                return 204, {}
            with self.subTest(installed=installed, message=message):
                obj = self.cluster()
                obj.api = SimpleNamespace(call=call)
                with patch.object(recover, 'run', lambda argv, data=None: 'service-account-jwt\n'):
                    if message:
                        with self.assertRaisesRegex(RuntimeError, message):
                            obj.verify_wstack_logins(installed)
                    else:
                        obj.verify_wstack_logins(installed)
                revoked = [token for path, _, token in calls if path == 'auth/token/revoke-self']
                self.assertIn('store-login', revoked)
                self.assertEqual('let-in' in revoked, lets_in is not None)
                # The roles are tried only once the store's rights are as expected, each of them.
                tried = [role for _, role, _ in calls if role in recover.WSTACK_ROLES]
                if message is None:
                    self.assertEqual(tried, list(recover.WSTACK_ROLES) if installed else [])
                elif lets_in is None:
                    self.assertEqual(tried, [])


class PrivateWriteTests(unittest.TestCase):
    def test_a_failed_write_leaves_the_earlier_file_whole_and_no_other_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'private' / 'revocation.json'
            recover.private_write(target, 'first\n')
            self.assertEqual(oct(target.stat().st_mode & 0o777), '0o600')
            with patch.object(recover.os, 'replace', side_effect=OSError('disk full')), self.assertRaises(OSError):
                recover.private_write(target, 'second\n')
            self.assertEqual(target.read_text(), 'first\n')
            self.assertEqual([item.name for item in target.parent.iterdir()], ['revocation.json'])
            recover.private_write(target, 'second\n')
            self.assertEqual((target.read_text(), oct(target.stat().st_mode & 0o777)), ('second\n', '0o600'))


if __name__ == '__main__':
    unittest.main()
