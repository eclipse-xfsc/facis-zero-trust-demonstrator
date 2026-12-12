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
    def __init__(self):
        self.steps = []

    def event(self, step, **fields):
        self.steps.append(step)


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
                options = {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':'owned-pod-uid'}}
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


class KubeAPI:
    """sys/auth without kubernetes/; role reads answer what was written; optional role-write failure."""
    def __init__(self, fail_role=False, foreign=False):
        self.calls, self.roles, self.fail_role, self.foreign = [], {}, fail_role, foreign

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if path.startswith('sys/policies/acl/'):
            role = path.rsplit('ztd-m3-', 1)[1]
            return 200, {'data': {'policy': (recover.REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text()}}
        if path == 'sys/auth':
            return 200, {'data': {'token/': {'type': 'token'}, **({'kubernetes/': {'type': 'jwt'}} if self.foreign else {})}}
        if path == 'auth/kubernetes/config':
            return 200, {'data': dict(recover.KUBE_CONFIG)}
        if path == 'auth/kubernetes/role?list=true':
            return 200, {'data': {'keys': list(self.roles)}}
        if path.startswith('auth/kubernetes/role/'):
            name = path.rsplit('/', 1)[1]
            if method == 'POST':
                if self.fail_role and self.roles:
                    raise RuntimeError('injected role failure')
                self.roles[name] = data
            return 200, {'data': self.roles.get(name, {})}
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

    def test_foreign_method_at_the_path_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(foreign=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'another type'):
                p.configure_kubernetes_auth()
            self.assertFalse(api.roles)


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


class CommandLineTests(unittest.TestCase):
    def script(self, *argv):
        return subprocess.run(['python3', str(PATH), *argv], capture_output=True, text=True)

    def test_modes_belong_to_run_and_an_existing_record_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            out = str(Path(directory) / 'out')
            for argv, message in (
                    (['plan', '--out', out, '--wallet-service-token'], 'is a mode of run'),
                    (['self-test', '--out', out, '--tokens-only'], 'is a mode of run'),
                    (['run', '--out', out, '--tokens-only', '--wallet-service-token'], 'are exclusive'),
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
        self.assertNotIn('issued-token', json.dumps(obj.record.steps))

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
            self.assertNotIn('issued-token', json.dumps(obj.record.steps))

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


if __name__ == '__main__':
    unittest.main()
