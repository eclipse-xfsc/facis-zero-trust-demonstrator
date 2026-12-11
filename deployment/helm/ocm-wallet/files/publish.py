"""Publish the wallet's did:web document and JWKS for the static edge.

Asks the signer for both documents with the identity headers of the tenant, checks them against
the public keys of the tenant's transit engine, and writes the pair into one ConfigMap in one
update. Anything that does not check out leaves the ConfigMap as it is and fails the Job. Prints
what it did; never a token.
"""
import base64
import binascii
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

# DER of a P-256 SubjectPublicKeyInfo up to the uncompressed point (04 | X | Y).
P256_SPKI = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')
SERVICE_ACCOUNT = '/var/run/secrets/kubernetes.io/serviceaccount'
DOCUMENTS = (('did.json', '/v1/did/document'), ('jwks.json', '/v1/jwks'))
RELATIONSHIPS = ('authentication', 'assertionMethod', 'keyAgreement', 'capabilityInvocation', 'capabilityDelegation')


class Refused(Exception):
    """The documents do not check out, or a dependency did not answer as expected."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never followed: a followed one would carry the token elsewhere."""
    def redirect_request(self, *_):
        return None


# Every call names a Service of the zone: never through a proxy the environment names.
PLAIN = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def strict(text, what):
    """JSON as every reader reads it: an object, no key twice, no constant outside the grammar."""
    def pairs(items):
        seen = dict(items)
        if len(seen) != len(items):
            raise Refused(what + ' names a key twice')
        return seen
    def constant(name):
        raise Refused(what + ' holds ' + name + ', which is not JSON')
    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        raise Refused(what + ' is not JSON')
    if not isinstance(value, dict):
        raise Refused(what + ' is not a JSON object')
    return value


def secret(path, what):
    """A token from its file: one line of printable characters, or a refusal that shows none of it."""
    try:
        with open(path, encoding='ascii') as stream:
            value = stream.read().strip()
    except (OSError, ValueError):
        raise Refused(what + ' cannot be read')
    if not re.fullmatch(r'[\x21-\x7e]+', value):
        raise Refused(what + ' is empty or is not one line')
    return value


def env(name):
    value = os.environ.get(name, '')
    if not value:
        raise Refused('missing setting ' + name)
    return value


def call(opener, method, url, headers, body=None):
    request = urllib.request.Request(url, method=method, headers=headers, data=body)
    try:
        with opener.open(request, timeout=15) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except (OSError, http.client.HTTPException, ValueError) as error:
        # The type only: an error's text can quote a header.
        raise Refused(method + ' ' + url.split('?')[0] + ': ' + type(error).__name__)


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def point(pem):
    """(x, y) of a P-256 public key in PEM, as a JWK writes them."""
    if not isinstance(pem, str):
        raise Refused('a transit public key is not PEM')
    body = ''.join(line for line in pem.strip().splitlines() if not line.startswith('-----'))
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise Refused('a transit public key is not PEM')
    if len(der) != len(P256_SPKI) + 65 or not der.startswith(P256_SPKI) or der[len(P256_SPKI)] != 4:
        raise Refused('a transit public key is not an uncompressed P-256 point')
    raw = der[len(P256_SPKI) + 1:]
    return b64url(raw[:32]), b64url(raw[32:])


def jwk_point(jwk, where):
    if not isinstance(jwk, dict) or jwk.get('kty') != 'EC' or jwk.get('crv') != 'P-256':
        raise Refused(where + ' holds a key that is not EC P-256')
    x, y = jwk.get('x'), jwk.get('y')
    if not (isinstance(x, str) and isinstance(y, str)):
        raise Refused(where + ' holds a key without x and y')
    if 'd' in jwk:
        raise Refused(where + ' holds private key material')
    return x.rstrip('='), y.rstrip('=')


def engine_keys(bao, mount, key, token):
    """The public keys of the engine, every version of every key, and the tenant key's latest."""
    headers = {'X-Vault-Token': token}
    status, body = call(PLAIN, 'GET', bao + '/v1/' + mount + '/keys?list=true', headers)
    if status != 200:
        raise Refused('listing ' + mount + '/keys: HTTP ' + str(status))
    try:
        names = strict(body, 'the key list')['data']['keys']
        if not isinstance(names, list) or not all(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9._-]+', name) for name in names):
            raise TypeError
    except (KeyError, TypeError):
        raise Refused('the key-value store answered an unexpected key list')
    if key not in names:
        raise Refused('the engine ' + mount + ' does not hold the key ' + key)
    known, latest = set(), None
    for name in names:
        status, body = call(PLAIN, 'GET', bao + '/v1/' + mount + '/keys/' + name, headers)
        if status != 200:
            raise Refused('reading ' + mount + '/keys/' + name + ': HTTP ' + str(status))
        try:
            data = strict(body, 'the key ' + name)['data']
            current, versions = int(data['latest_version']), data['keys'].items()
        except (KeyError, TypeError, ValueError, AttributeError):
            raise Refused('the key-value store answered an unexpected key: ' + mount + '/keys/' + name)
        for version, entry in versions:
            if not isinstance(entry, dict) or 'public_key' not in entry:
                raise Refused(mount + '/keys/' + name + ' is not an asymmetric key')
            xy = point(entry['public_key'])
            known.add(xy)
            if name == key and str(version) == str(current):
                latest = xy
    if latest is None:
        raise Refused('the latest version of ' + mount + '/keys/' + key + ' has no public key')
    return known, latest


def check(did_text, jwks_text, did, known, latest):
    """Refuse a pair that is not this DID's, names a key or a controller outside it, lists a key
    the engine does not hold, leaves the tenant's key out, or whose two documents disagree."""
    document, jwks = strict(did_text, 'the document'), strict(jwks_text, 'the JWKS')
    if document.get('id') != did:
        raise Refused('the document is not that of ' + did)
    if document.get('controller', did) not in (did, [did]):
        raise Refused('the document names another controller')
    methods = document.get('verificationMethod')
    if not isinstance(methods, list) or not methods:
        raise Refused('the document lists no key')
    in_document, ids = set(), set()
    for method in methods:
        if not isinstance(method, dict) or not isinstance(method.get('id'), str) or not method['id'].startswith(did + '#'):
            raise Refused('a verification method is not under ' + did)
        if method['id'] in ids:
            raise Refused('two verification methods share an id')
        ids.add(method['id'])
        if method.get('controller', did) != did:
            raise Refused('a verification method names another controller')
        # One way to state a key, the one that is checked: any other form would pass unread.
        if [name for name in method if name.startswith('publicKey') and name != 'publicKeyJwk'] \
                or 'blockchainAccountId' in method or 'ethereumAddress' in method:
            raise Refused('a verification method states a key in a form that is not checked')
        in_document.add(jwk_point(method.get('publicKeyJwk'), 'the document'))
    # A relationship may only point at a method above: an embedded method or another DID's key
    # would be a key nobody compared with the engine.
    for name in RELATIONSHIPS:
        entries = document.get(name, [])
        if not isinstance(entries, list) or not all(isinstance(entry, str) and entry in ids for entry in entries):
            raise Refused(name + ' names something that is not one of the verification methods')
    if not isinstance(jwks.get('keys'), list) or not jwks['keys']:
        raise Refused('the JWKS lists no key')
    in_jwks = {jwk_point(jwk, 'the JWKS') for jwk in jwks['keys']}
    if not in_document <= known:
        raise Refused('the document lists a key the transit engine does not hold')
    if latest not in in_document:
        raise Refused("the document does not list the tenant key's current version")
    if in_jwks != in_document:
        raise Refused('the JWKS and the document do not list the same keys')
    return len(in_document)


def fetch(signer, headers, did, known, latest, attempts, pause):
    """Both documents from the signer, checked; repeated while the signer is still starting."""
    last = None
    for attempt in range(attempts):
        if attempt:
            time.sleep(pause)
        try:
            texts = {}
            for name, path in DOCUMENTS:
                status, body = call(PLAIN, 'GET', signer + path, headers)
                if status != 200:
                    raise Refused('the signer answered HTTP ' + str(status) + ' for ' + path)
                texts[name] = body.decode('utf-8')
            count = check(texts['did.json'], texts['jwks.json'], did, known, latest)
            return texts, count
        except (Refused, UnicodeDecodeError) as error:
            last = error if isinstance(error, Refused) else Refused('the signer answered bytes that are not UTF-8')
    raise last


def publish(texts, namespace, name):
    """One get and one update of the one ConfigMap this identity may touch; both files in one write."""
    bearer = secret(SERVICE_ACCOUNT + '/token', "the account's token")
    try:
        context = ssl.create_default_context(cafile=SERVICE_ACCOUNT + '/ca.crt')
    except (OSError, ssl.SSLError):
        raise Refused("the cluster's CA certificate cannot be read")
    api = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=context))
    url = 'https://kubernetes.default.svc/api/v1/namespaces/' + namespace + '/configmaps/' + name
    headers = {'Authorization': 'Bearer ' + bearer, 'Accept': 'application/json', 'Content-Type': 'application/json'}
    for _ in range(5):
        status, body = call(api, 'GET', url, headers)
        if status != 200:
            raise Refused('reading the ConfigMap ' + namespace + '/' + name + ': HTTP ' + str(status))
        current = strict(body, 'the ConfigMap')
        if current.get('data') == texts and not current.get('binaryData'):
            return 'unchanged'
        had = bool(current.get('data'))
        current['data'] = texts
        current.pop('binaryData', None)
        status, _ = call(api, 'PUT', url, headers, json.dumps(current).encode())
        if status == 200:
            return 'replaced' if had else 'first'
        if status != 409:
            raise Refused('updating the ConfigMap ' + namespace + '/' + name + ': HTTP ' + str(status))
    raise Refused('the ConfigMap kept changing under the update')


def main():
    try:
        did, host, mount, key = env('DID'), env('TENANT_HOST'), env('MOUNT'), env('KEY')
        token = secret(env('TOKEN_FILE'), "the release's OpenBao token")
        attempts = os.environ.get('ATTEMPTS', '24')
        if not re.fullmatch(r'[1-9][0-9]{0,2}', attempts):
            raise Refused('ATTEMPTS must be a number from 1 to 999')
        known, latest = engine_keys(env('BAO_ADDR'), mount, key, token)
        # What the edge used to set on every request: the DID, the engine and its type, the origin.
        headers = {'Host': host, 'x-did': did, 'x-namespace': mount, 'x-engine': 'transit', 'x-origin': 'https://' + host}
        texts, count = fetch(env('SIGNER_URL'), headers, did, known, latest,
            int(attempts), float(os.environ.get('PAUSE_SECONDS', '5')))
        outcome = publish(texts, env('EDGE_NAMESPACE'), env('DOCUMENTS_CONFIGMAP'))
    except Refused as error:
        print('publish: refused: ' + str(error) + '; the published pair, if any, is left as it is', flush=True)
        return 1
    except Exception as error:
        # Nothing was written: every write is the last step of a path that ends above. The type
        # only, never the error's text or a traceback, which could quote a token.
        print('publish: refused: unexpected ' + type(error).__name__ + '; the published pair, if any, is left as it is', flush=True)
        return 1
    print('publish: ' + did + ': ' + str(count) + ' key(s), each one of ' + mount + "; " + outcome
        + ' (' + ', '.join(name + ' ' + str(len(text.encode())) + ' bytes' for name, text in sorted(texts.items())) + ')', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
