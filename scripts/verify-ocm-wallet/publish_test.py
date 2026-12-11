#!/usr/bin/env python3
"""Tests of the wallet's publisher (deployment/helm/ocm-wallet/files/publish.py): what it checks
before it writes, and that a pair that does not check out is never written.

  python3 scripts/verify-ocm-wallet/publish_test.py
"""
import base64
import importlib.util
import sys
import json
import ssl
from pathlib import Path
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True   # the script is imported from the chart, which must stay as committed
PATH = Path(__file__).resolve().parents[2] / 'deployment/helm/ocm-wallet/files/publish.py'
spec = importlib.util.spec_from_file_location('publish', PATH)
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)

DID = 'did:web:wallet.example.test'


def pem(x, y):
    der = publish.P256_SPKI + b'\x04' + x + y
    return '-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(der).decode() + '\n-----END PUBLIC KEY-----\n'


def jwk(x, y, **extra):
    return {'kty': 'EC', 'crv': 'P-256', 'x': publish.b64url(x), 'y': publish.b64url(y), **extra}


A = (bytes(range(32)), bytes(range(32, 64)))
B = (bytes(range(64, 96)), bytes(range(96, 128)))
XY = lambda key: (publish.b64url(key[0]), publish.b64url(key[1]))


def document(*keys, did=DID, controller=DID):
    return json.dumps({'id': did, 'verificationMethod': [
        {'id': did + '#key-' + str(i), 'type': 'JsonWebKey2020', 'controller': controller, 'publicKeyJwk': jwk(*key)}
        for i, key in enumerate(keys)]})


def jwks(*keys):
    return json.dumps({'keys': [jwk(*key) for key in keys]})


class CheckTests(unittest.TestCase):
    def test_a_pem_key_gives_the_coordinates_a_jwk_writes(self):
        self.assertEqual(publish.point(pem(*A)), XY(A))
        for bad in ('not pem', pem(A[0], A[1][:-1]), pem(*A).replace('M', '!', 1)):
            with self.assertRaises(publish.Refused):
                publish.point(bad)

    def test_a_pair_that_lists_the_tenant_key_of_the_engine_passes(self):
        self.assertEqual(publish.check(document(A), jwks(A), DID, {XY(A)}, XY(A)), 1)
        self.assertEqual(publish.check(document(A, B), jwks(B, A), DID, {XY(A), XY(B)}, XY(A)), 2)

    def test_every_other_pair_is_refused(self):
        cases = {
            'not JSON': ('<html>', jwks(A), {XY(A)}, 'not JSON'),
            'another DID': (document(A, did='did:web:other.example.test'), jwks(A), {XY(A)}, 'is not that of'),
            'no key (sealed store)': (document(), jwks(A), {XY(A)}, 'lists no key'),
            'a key the engine does not hold': (document(A, B), jwks(A, B), {XY(A)}, 'does not hold'),
            'the tenant key left out': (document(B), jwks(B), {XY(A), XY(B)}, "tenant key's current version"),
            'the JWKS disagrees': (document(A), jwks(B), {XY(A), XY(B)}, 'do not list the same keys'),
            'an empty JWKS': (document(A), json.dumps({'keys': []}), {XY(A)}, 'JWKS lists no key'),
            'another controller': (document(A, controller='did:web:other.example.test'), jwks(A), {XY(A)}, 'another controller'),
            'private key material': (document(A), json.dumps({'keys': [jwk(*A, d='secret')]}), {XY(A)}, 'private key material'),
            'not an EC key': (document(A), json.dumps({'keys': [{'kty': 'RSA', 'n': 'x', 'e': 'AQAB'}]}), {XY(A)}, 'not EC P-256'),
        }
        for name, (did_text, jwks_text, known, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(publish.Refused, message):
                publish.check(did_text, jwks_text, DID, known, XY(A))

    def test_a_key_or_a_controller_stated_outside_the_checked_methods_is_refused(self):
        good = json.loads(document(A))
        method = good['verificationMethod'][0]
        other = 'did:web:other.example.test'
        cases = {
            'the signer\'s own shape passes': ({'controller': DID, 'authentication': [method['id']], 'assertionMethod': [method['id']]}, None),
            'a document controller that is another DID': ({'controller': other}, 'another controller'),
            'an embedded method in a relationship': ({'authentication': [{'id': DID + '#x', 'publicKeyJwk': jwk(*B)}]}, 'authentication names'),
            'a relationship to another DID\'s key': ({'assertionMethod': [other + '#k']}, 'assertionMethod names'),
            'a relationship that is not a list': ({'keyAgreement': method['id']}, 'keyAgreement names'),
            'a second form of the key': ({'verificationMethod': [{**method, 'publicKeyMultibase': 'zOther'}]}, 'form that is not checked'),
            'two methods with one id': ({'verificationMethod': [method, method]}, 'share an id'),
            'private key material in the document': ({'verificationMethod': [{**method, 'publicKeyJwk': jwk(*A, d='secret')}]}, 'private key material'),
            'a method outside the DID': ({'verificationMethod': [{**method, 'id': other + '#k'}]}, 'not under'),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name):
                text = json.dumps({**good, **change})
                if message is None:
                    self.assertEqual(publish.check(text, jwks(A), DID, {XY(A)}, XY(A)), 1)
                else:
                    with self.assertRaisesRegex(publish.Refused, message):
                        publish.check(text, jwks(A), DID, {XY(A)}, XY(A))

    def test_json_that_two_readers_could_read_differently_is_refused(self):
        twice = '{"id": "did:web:other.example.test", ' + document(A)[1:]
        for name, text, message in (('a key twice', twice, 'names a key twice'), ('NaN', '{"id": NaN}', 'not JSON'),
                                    ('a list', '[]', 'not a JSON object'), ('nesting without end', '[' * 100000, 'is not JSON')):
            with self.subTest(name), self.assertRaisesRegex(publish.Refused, message):
                publish.check(text, jwks(A), DID, {XY(A)}, XY(A))


class Zone:
    """The three services the publisher calls: OpenBao, the signer and the Kubernetes API."""
    def __init__(self, keys=None, served=(A,), sealed=False, stored=None):
        self.keys = keys if keys is not None else {'wallet': [A]}
        self.served, self.sealed = served, sealed
        self.configmap = {'metadata': {'name': 'documents', 'resourceVersion': '7', 'labels': {'keep': 'me'}}}
        if stored:
            self.configmap['data'] = stored
        self.requests, self.puts, self.conflicts = [], [], 0
        # answers: {part of a URL: (status, body)} given instead of the service's own; signer_down:
        # how many calls to the signer fail before it answers.
        self.answers, self.signer_down = {}, 0

    def call(self, opener, method, url, headers, body=None):
        self.requests.append((method, url, dict(headers)))
        for part, answer in self.answers.items():
            if part in url:
                return answer
        if 'signer' in url and self.signer_down:
            self.signer_down -= 1
            raise publish.Refused('GET ' + url + ': ConnectionRefusedError')
        if '/v1/ocm/t/keys?list=true' in url:
            return (503, b'{}') if self.sealed else (200, json.dumps({'data': {'keys': list(self.keys)}}).encode())
        if '/v1/ocm/t/keys/' in url:
            versions = self.keys[url.rsplit('/', 1)[1]]
            return 200, json.dumps({'data': {'latest_version': len(versions),
                'keys': {str(i + 1): {'public_key': pem(*key)} for i, key in enumerate(versions)}}}).encode()
        if url.endswith('/v1/did/document'):
            return 200, document(*self.served).encode()
        if url.endswith('/v1/jwks'):
            return 200, jwks(*self.served).encode()
        if '/configmaps/documents' in url and method == 'GET':
            return 200, json.dumps(self.configmap).encode()
        if '/configmaps/documents' in url and method == 'PUT':
            if self.conflicts:
                self.conflicts -= 1
                return 409, b'{}'
            if json.loads(body)['metadata'].get('resourceVersion') != self.configmap['metadata']['resourceVersion']:
                return 409, b'{}'   # the API server refuses an update of another version
            self.configmap = json.loads(body)
            self.puts.append(self.configmap)
            return 200, body
        raise AssertionError('unexpected call ' + method + ' ' + url)


class RunTests(unittest.TestCase):
    ENV = {'DID': DID, 'TENANT_HOST': 'wallet.example.test', 'MOUNT': 'ocm/t', 'KEY': 'wallet',
           'BAO_ADDR': 'http://bao:8200', 'SIGNER_URL': 'http://signer:8080', 'EDGE_NAMESPACE': 'edge',
           'DOCUMENTS_CONFIGMAP': 'documents', 'ATTEMPTS': '2', 'PAUSE_SECONDS': '0'}

    def run_main(self, zone, store_token='store-token\n', env=None, call=None):
        import io, tempfile, contextlib
        with tempfile.TemporaryDirectory() as directory:
            for name, text in (('token', 'api-bearer'), ('ca.crt', ''), ('bao', store_token)):
                (Path(directory) / name).write_text(text)
            output = io.StringIO()
            with patch.dict('os.environ', {**self.ENV, 'TOKEN_FILE': directory + '/bao', **(env or {})}), \
                    patch.object(publish, 'SERVICE_ACCOUNT', directory), patch.object(publish, 'call', call or zone.call), \
                    patch.object(publish.ssl, 'create_default_context', lambda cafile=None: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)), \
                    contextlib.redirect_stdout(output):
                code = publish.main()
        return code, output.getvalue()

    def test_a_first_publication_writes_both_files_in_one_update_and_keeps_the_objects_metadata(self):
        zone = Zone()
        code, output = self.run_main(zone)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(zone.puts), 1)
        written = zone.puts[0]
        self.assertEqual(sorted(written['data']), ['did.json', 'jwks.json'])
        self.assertEqual(written['data']['did.json'], document(A))
        self.assertEqual(written['metadata'], {'name': 'documents', 'resourceVersion': '7', 'labels': {'keep': 'me'}})
        self.assertIn('first', output)
        # The signer is asked as the tenant, the store with its token, the API with the account's.
        signer = [h for m, u, h in zone.requests if u.endswith('/v1/did/document')][0]
        self.assertEqual(signer, {'Host': 'wallet.example.test', 'x-did': DID, 'x-namespace': 'ocm/t',
            'x-engine': 'transit', 'x-origin': 'https://wallet.example.test'})
        self.assertTrue(all(h == {'X-Vault-Token': 'store-token'} for m, u, h in zone.requests if '/v1/ocm/' in u))
        for secret in ('store-token', 'api-bearer'):
            self.assertNotIn(secret, output)

    def test_an_unchanged_pair_is_not_written_and_a_changed_one_replaces_it(self):
        same = Zone(stored={'did.json': document(A), 'jwks.json': jwks(A)})
        code, output = self.run_main(same)
        self.assertEqual((code, same.puts), (0, []))
        self.assertIn('unchanged', output)
        other = Zone(keys={'wallet': [B, A]}, stored={'did.json': document(B), 'jwks.json': jwks(B)})
        code, output = self.run_main(other)
        self.assertEqual((code, len(other.puts)), (0, 1))
        self.assertIn('replaced', output)

    def test_a_refusal_writes_nothing_and_fails(self):
        stored = {'did.json': document(A), 'jwks.json': jwks(A)}
        for name, zone in (('sealed store', Zone(sealed=True, stored=stored)),
                           ('a key that is not the engine\'s', Zone(served=(B,), stored=stored)),
                           ('no key in the document', Zone(served=(), stored=stored)),
                           ('the tenant key is not in the engine', Zone(keys={'other': [A]}, stored=stored))):
            with self.subTest(name):
                code, output = self.run_main(zone)
                self.assertEqual(code, 1)
                self.assertEqual(zone.puts, [])
                self.assertFalse([m for m, u, h in zone.requests if m == 'PUT'])
                self.assertEqual(zone.configmap['data'], stored)
                self.assertIn('publish: refused:', output)

    def test_an_answer_of_an_unexpected_shape_is_a_refusal_and_never_a_traceback(self):
        stored = {'did.json': document(A), 'jwks.json': jwks(A)}
        shapes = {
            'the key list is not JSON': {'keys?list=true': (200, b'<html>')},
            'the key list has no data': {'keys?list=true': (200, b'{}')},
            'the key list is null': {'keys?list=true': (200, b'{"data": {"keys": null}}')},
            'a key name that is a path': {'keys?list=true': (200, b'{"data": {"keys": ["wallet", "../../sys/x"]}}')},
            'the key has no latest version': {'/keys/wallet': (200, b'{"data": {"keys": {}}}')},
            'the key versions are a list': {'/keys/wallet': (200, b'{"data": {"latest_version": 1, "keys": []}}')},
            'a symmetric key': {'/keys/wallet': (200, b'{"data": {"latest_version": 1, "keys": {"1": 1700000000}}}')},
            'a public key that is not text': {'/keys/wallet': (200, b'{"data": {"latest_version": 1, "keys": {"1": {"public_key": 7}}}}')},
            'the store redirects': {'keys?list=true': (307, b'')},
            'the signer answers 503': {'/v1/did/document': (503, b'')},
            'the signer answers bytes that are not text': {'/v1/jwks': (200, b'\xff\xfe')},
            'the ConfigMap cannot be read': {'/configmaps/documents': (403, b'{}')},
            'the ConfigMap answer is not an object': {'/configmaps/documents': (200, b'[]')},
        }
        for name, answers in shapes.items():
            with self.subTest(name):
                zone = Zone(stored=stored)
                zone.answers = answers
                code, output = self.run_main(zone)
                self.assertEqual(code, 1, output)
                self.assertEqual(zone.puts, [])
                self.assertTrue(output.startswith('publish: refused:'), output)
                self.assertEqual(len(output.strip().splitlines()), 1)   # one line, no traceback

    def test_a_setting_or_a_token_that_cannot_be_used_is_refused_without_showing_it(self):
        for name, kwargs in (('a token of two lines', {'store_token': 'store-token\nsecond-line\n'}),
                             ('an empty token', {'store_token': '\n'}),
                             ('no attempts', {'env': {'ATTEMPTS': '0'}}), ('attempts that are not a number', {'env': {'ATTEMPTS': 'abc'}}),
                             ('a missing setting', {'env': {'DID': ''}})):
            with self.subTest(name):
                zone = Zone()
                code, output = self.run_main(zone, **kwargs)
                self.assertEqual((code, zone.puts), (1, []), output)
                self.assertTrue(output.startswith('publish: refused:'), output)
                for secret in ('store-token', 'second-line', 'api-bearer'):
                    self.assertNotIn(secret, output)

    def test_an_error_nobody_foresaw_is_reported_by_its_type_only(self):
        def broken(opener, method, url, headers, body=None):
            raise ZeroDivisionError('header X-Vault-Token: store-token')
        zone = Zone()
        code, output = self.run_main(zone, call=broken)
        self.assertEqual(code, 1)
        self.assertIn('unexpected ZeroDivisionError', output)
        self.assertNotIn('store-token', output)

    def test_a_signer_that_is_still_starting_is_asked_again(self):
        zone = Zone()
        zone.signer_down = 1
        code, output = self.run_main(zone)
        self.assertEqual((code, len(zone.puts)), (0, 1), output)
        late = Zone()
        late.signer_down = 5
        code, output = self.run_main(late)
        self.assertEqual((code, late.puts), (1, []), output)

    def test_an_update_that_keeps_conflicting_gives_up_without_a_partial_write(self):
        zone = Zone()
        zone.conflicts = 9
        code, output = self.run_main(zone)
        self.assertEqual((code, zone.puts), (1, []), output)
        self.assertIn('kept changing', output)

    def test_a_conflicting_update_is_read_again_and_retried(self):
        zone = Zone()
        zone.conflicts = 2
        code, output = self.run_main(zone)
        self.assertEqual((code, len(zone.puts)), (0, 1), output)
        self.assertEqual(len([m for m, u, h in zone.requests if m == 'GET' and 'configmaps' in u]), 3)


class TransportTests(unittest.TestCase):
    """call() against a real local server: what it turns into a refusal, and what it never follows."""
    def serve(self, handler):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        seen = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get('X-Vault-Token')))
                handler(self)
            def log_message(self, *_):
                pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return 'http://127.0.0.1:' + str(server.server_port), seen

    def test_a_redirect_is_an_answer_and_the_token_goes_nowhere_else(self):
        target, at_target = self.serve(lambda h: (h.send_response(200), h.end_headers(), h.wfile.write(b'{}')))
        def redirect(h):
            h.send_response(307)
            h.send_header('Location', target + '/elsewhere')
            h.end_headers()
        source, _ = self.serve(redirect)
        status, _ = publish.call(publish.PLAIN, 'GET', source + '/v1/x', {'X-Vault-Token': 'store-token'})
        self.assertEqual(status, 307)
        self.assertEqual(at_target, [])

    def test_a_broken_answer_and_a_header_that_cannot_be_sent_are_refusals_without_the_token(self):
        def cut(h):
            h.send_response(200)
            h.send_header('Content-Length', '100')
            h.end_headers()
            h.wfile.write(b'{')
        source, _ = self.serve(cut)
        for headers in ({}, {'X-Vault-Token': 'store-token\nsecond-line'}):
            with self.assertRaises(publish.Refused) as raised:
                publish.call(publish.PLAIN, 'GET', source + '/v1/x', headers)
            self.assertNotIn('store-token', str(raised.exception))

    def test_a_proxy_of_the_environment_is_not_used(self):
        source, seen = self.serve(lambda h: (h.send_response(200), h.end_headers(), h.wfile.write(b'{}')))
        with patch.dict('os.environ', {'http_proxy': 'http://127.0.0.1:9', 'HTTP_PROXY': 'http://127.0.0.1:9', 'no_proxy': '', 'NO_PROXY': ''}):
            status, _ = publish.call(publish.PLAIN, 'GET', source + '/v1/x', {})
        self.assertEqual((status, len(seen)), (200, 1))


if __name__ == '__main__':
    unittest.main()
