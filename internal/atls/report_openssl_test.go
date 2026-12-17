package atls_test

// What is signed in an attestation report, as the zone's attester sends it (CMC v0.9.15, sw driver;
// listed from a report of the stand-in cmcd of atlstest, which serves Attest as cmcd does):
//
//   - The envelope: the AttestationReport in CBOR, as the gRPC Attest answer carries it. It is not
//     signed itself. Its context (the caller's nonce, the signed metadata, the collateral) is bound
//     to the evidence: the evidence's nonce is the SHA-256 of the encoded context.
//   - The evidence (type "SW Evidence"): a JWS in flattened JSON serialization, ES256, no x5c. Its
//     signer's key is the bare public key (PEM) of the collateral of the same type, carried in the
//     report with no certificate. Evidence.Signature and Evidence.AddData are empty.
//   - Each signed metadata item (the image description and the manifest): a JWS in flattened JSON
//     serialization, ES256, with the signer's chain in the protected x5c header (the signer's
//     certificate, then the zone CA). The chain ends at the metadata CA of the receiver's
//     configuration (rootCas), which the report does not carry as a trust anchor.
//   - Nothing else: no COSE signature, no certificate in the context or the collateral.
//
// TestReportSignaturesVerifyWithOpenSSL verifies each of these signatures with the openssl binary;
// the attestation library only decodes the envelope.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/grpcapi"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

// osslJWS is a JWS in flattened JSON serialization. Signatures and Header are read only to refuse
// a form the check does not know.
type osslJWS struct {
	Protected  string          `json:"protected"`
	Payload    string          `json:"payload"`
	Signature  string          `json:"signature"`
	Header     json.RawMessage `json:"header"`
	Signatures json.RawMessage `json:"signatures"`
}

// osslPart is one signed part of a report and what openssl needs to verify it.
type osslPart struct {
	name  string
	jws   osslJWS
	key   []byte   // the signer's public key (PEM), for the evidence
	chain [][]byte // the signer's chain (DER, signer first), for a metadata item
}

// ZT-31: every signature of a report as the zone's attester produces it verifies with the openssl
// binary alone, each metadata signer's chain verifies up to the configured root, and one changed
// bit of the signed data or of the signature makes openssl refuse the part.
func TestReportSignaturesVerifyWithOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("openssl not found: this check verifies the report's signatures with the openssl binary and needs it on PATH (%v)", err)
	}
	pki := atlstest.NewPKI(t)
	zone := atlstest.NewZone(t, pki, "zone-a")
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	raw := osslAttest(t, zone.StartCmcd(t), nonce)
	if len(raw) == 0 || raw[0]&0xe0 != 0xa0 {
		t.Fatalf("the attester's report is not a CBOR map (first byte %#x)", raw[0])
	}

	// The attestation library decodes the envelope; nothing below verifies with it.
	cbor, err := ar.NewCborSerializer()
	if err != nil {
		t.Fatal(err)
	}
	var report ar.AttestationReport
	if err := cbor.Unmarshal(raw, &report); err != nil {
		t.Fatalf("decode the report's envelope: %v", err)
	}
	found, parts := osslParts(t, &report)
	t.Logf("openssl: %s", osslRun(t, openssl, "version"))

	dir := t.TempDir()
	root := pki.CAFile // the configured trust root, never a certificate taken from the report
	verified := 0
	for i, p := range parts {
		pdir := filepath.Join(dir, fmt.Sprintf("part-%d", i))
		if err := os.Mkdir(pdir, 0o700); err != nil {
			t.Fatal(err)
		}
		input := []byte(p.jws.Protected + "." + p.jws.Payload)
		sig := osslRawSignature(t, p)
		key := p.key
		if p.chain != nil {
			osslVerifyChain(t, openssl, pdir, p, root)
			key = osslPublicKeyOf(t, openssl, pdir, p.chain[0])
		}
		if out, ok := osslVerify(t, openssl, pdir, key, input, sig); !ok {
			t.Fatalf("%s: openssl did not verify the signature: %s", p.name, out)
		}

		// One bit of the signed bytes, then one bit of the signature: openssl refuses each.
		bad := bytes.Clone(input)
		bad[len(bad)/2] ^= 0x01
		if out, ok := osslVerify(t, openssl, pdir, key, bad, sig); ok || !strings.Contains(out, "Verification failure") {
			t.Fatalf("%s: openssl accepted the signed bytes with one bit changed: %s", p.name, out)
		}
		badSig := bytes.Clone(sig)
		badSig[len(badSig)-1] ^= 0x01
		if out, ok := osslVerify(t, openssl, pdir, key, input, badSig); ok || !strings.Contains(out, "Verification failure") {
			t.Fatalf("%s: openssl accepted the signature with one bit changed: %s", p.name, out)
		}
		verified++
		t.Logf("%s: verified by openssl (ES256, %s); a changed bit of the signed bytes or of the signature is refused", p.name, osslKeySource(p))
	}
	if verified != found {
		t.Fatalf("the report holds %d signed parts, openssl verified %d", found, verified)
	}

	// The unsigned context is bound to the evidence: the evidence's nonce is its SHA-256, computed
	// here by openssl too.
	osslContextBound(t, openssl, dir, &report)
}

// osslAttest asks the cmcd at addr for a report over gRPC, as the attested-TLS client does.
func osslAttest(t *testing.T, addr string, nonce []byte) []byte {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := grpcapi.NewCMCServiceClient(conn).Attest(ctx,
		&grpcapi.AttestationRequest{Version: grpcapi.GetVersion(), Nonce: nonce}, grpc.WaitForReady(true))
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	return resp.Report
}

// osslParts counts the report's signed parts and lists the ones the check knows how to verify. A
// part of another form (a signature or additional data beside the evidence, a certificate in the context or the
// collateral, a metadata item named but not carried, a JWS that is not flattened ES256) fails the
// test, so a report whose layout changes cannot pass with a part left unverified; so does a report
// with no evidence or no signed metadata item, which would leave nothing to verify.
func osslParts(t *testing.T, r *ar.AttestationReport) (found int, parts []osslPart) {
	t.Helper()
	if err := osslHasSignedParts(r); err != nil {
		t.Fatal(err)
	}
	found = len(r.Evidences) + len(r.Context.Metadata)
	if len(r.Context.Certs) != 0 {
		t.Fatalf("the report's context carries %d certificates the check does not know", len(r.Context.Certs))
	}
	if len(r.Context.Digests) != len(r.Context.Metadata) {
		t.Fatalf("the report names %d metadata items and carries %d", len(r.Context.Digests), len(r.Context.Metadata))
	}
	collateral := map[string]ar.Collateral{}
	for _, c := range r.Context.Collateral {
		if len(c.Certs) != 0 {
			t.Fatalf("the collateral of %s carries certificates the check does not know", c.Type)
		}
		collateral[c.Type] = c
	}
	for i, e := range r.Evidences {
		if len(e.Signature) != 0 || len(e.AddData) != 0 {
			t.Fatalf("evidence %d (%s) carries a signature or additional data beside its data", i, e.Type)
		}
		c, ok := collateral[e.Type]
		if !ok || len(c.Key) == 0 {
			t.Fatalf("evidence %d (%s) has no public key in the collateral", i, e.Type)
		}
		parts = append(parts, osslPart{name: fmt.Sprintf("evidence %q", e.Type), jws: osslParseJWS(t, e.Data, false), key: c.Key})
	}
	digests := make([]string, 0, len(r.Context.Metadata))
	for d := range r.Context.Metadata {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	for _, d := range digests {
		jws := osslParseJWS(t, r.Context.Metadata[d], true)
		parts = append(parts, osslPart{name: "metadata " + osslMetadataName(t, jws) + " (" + d[:12] + ")", jws: jws, chain: osslChain(t, jws)})
	}
	return found, parts
}

// osslParseJWS reads a flattened JWS signed with ES256; withX5c says whether its protected header
// must carry a chain.
func osslParseJWS(t *testing.T, raw []byte, withX5c bool) osslJWS {
	t.Helper()
	var j osslJWS
	if err := json.Unmarshal(raw, &j); err != nil || j.Protected == "" || j.Signature == "" || len(j.Signatures) != 0 || len(j.Header) != 0 {
		t.Fatalf("not a flattened JWS: %.120s", raw)
	}
	h := osslHeader(t, j)
	if h.Alg != "ES256" {
		t.Fatalf("a JWS signed with %q, not ES256", h.Alg)
	}
	if withX5c != (len(h.X5c) > 0) {
		t.Fatalf("a JWS whose x5c header is %v, expected one: %v", h.X5c != nil, withX5c)
	}
	return j
}

type osslProtected struct {
	Alg string   `json:"alg"`
	X5c []string `json:"x5c"`
}

func osslHeader(t *testing.T, j osslJWS) osslProtected {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(j.Protected)
	if err != nil {
		t.Fatalf("protected header: %v", err)
	}
	var h osslProtected
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("protected header: %v", err)
	}
	return h
}

func osslChain(t *testing.T, j osslJWS) [][]byte {
	t.Helper()
	var chain [][]byte
	for _, c := range osslHeader(t, j).X5c {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			t.Fatalf("x5c: %v", err)
		}
		chain = append(chain, der)
	}
	return chain
}

func osslMetadataName(t *testing.T, j osslJWS) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(j.Payload)
	if err != nil {
		t.Fatalf("metadata payload: %v", err)
	}
	var m struct{ Type, Name string }
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("metadata payload: %v", err)
	}
	return fmt.Sprintf("%q (%s)", m.Name, m.Type)
}

func osslKeySource(p osslPart) string {
	if p.chain != nil {
		return fmt.Sprintf("signer's key from the x5c chain of %d certificates, chain verified up to the configured root", len(p.chain))
	}
	return "the collateral's public key, carried without a certificate"
}

// osslRawSignature returns a JWS ECDSA signature (r ‖ s, RFC 7518 3.4) in the DER form openssl reads.
func osslRawSignature(t *testing.T, p osslPart) []byte {
	t.Helper()
	sig, err := base64.RawURLEncoding.DecodeString(p.jws.Signature)
	if err != nil || len(sig) != 64 {
		t.Fatalf("%s: an ES256 signature is 64 bytes, got %d (%v)", p.name, len(sig), err)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// osslVerify runs openssl dgst -sha256 -verify; ok is openssl's own verdict.
func osslVerify(t *testing.T, openssl, dir string, key, input, sig []byte) (out string, ok bool) {
	t.Helper()
	keyFile, inFile, sigFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "signing-input"), filepath.Join(dir, "signature.der")
	for f, b := range map[string][]byte{keyFile: key, inFile: input, sigFile: sig} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o, err := exec.Command(openssl, "dgst", "-sha256", "-verify", keyFile, "-signature", sigFile, inFile).CombinedOutput()
	out = strings.TrimSpace(string(o))
	return out, err == nil && out == "Verified OK"
}

// osslVerifyChain runs openssl verify on a metadata signer's chain: the configured root the only
// trusted certificate (no default CA path or store), the rest of x5c only as untrusted intermediates.
func osslVerifyChain(t *testing.T, openssl, dir string, p osslPart, root string) {
	t.Helper()
	leaf, rest := filepath.Join(dir, "signer.pem"), filepath.Join(dir, "untrusted.pem")
	var others []byte
	for _, der := range p.chain[1:] {
		others = append(others, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if err := os.WriteFile(leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.chain[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(others) > 0 {
		if err := os.WriteFile(rest, others, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		rest = ""
	}
	out := osslRun(t, openssl, append(osslChainArgs(root, rest), leaf)...)
	if !strings.HasSuffix(out, ": OK") {
		t.Fatalf("%s: openssl verify of the signer's chain: %s", p.name, out)
	}
}

// osslPublicKeyOf extracts a certificate's public key with openssl x509.
func osslPublicKeyOf(t *testing.T, openssl, dir string, der []byte) []byte {
	t.Helper()
	cert := filepath.Join(dir, "signer.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return []byte(osslRun(t, openssl, "x509", "-in", cert, "-pubkey", "-noout") + "\n")
}

// osslContextBound checks that each evidence's signed nonce is the SHA-256 of the report's encoded
// context, digested by openssl.
func osslContextBound(t *testing.T, openssl, dir string, r *ar.AttestationReport) {
	t.Helper()
	ctxFile := filepath.Join(dir, "context.cbor")
	if err := os.WriteFile(ctxFile, r.GetEncodedContext(), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := osslRun(t, openssl, "dgst", "-sha256", "-r", ctxFile)
	digest, _, _ = strings.Cut(digest, " ")
	if want := fmt.Sprintf("%x", sha256.Sum256(r.GetEncodedContext())); digest != want {
		t.Fatalf("openssl's SHA-256 of the context %s, expected %s", digest, want)
	}
	for _, e := range r.Evidences {
		var j osslJWS
		if err := json.Unmarshal(e.Data, &j); err != nil {
			t.Fatal(err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(j.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var ev ar.SwEvidence
		if err := json.Unmarshal(payload, &ev); err != nil {
			t.Fatalf("evidence payload: %v", err)
		}
		if fmt.Sprintf("%x", ev.Nonce) != digest {
			t.Fatalf("evidence %q signs nonce %x, not the context's SHA-256 %s", e.Type, ev.Nonce, digest)
		}
	}
	t.Logf("context: its SHA-256 (openssl) is the nonce each evidence signs, so the metadata, the collateral key and the caller's nonce are covered by the evidence's signature")
}

func osslRun(t *testing.T, openssl string, args ...string) string {
	t.Helper()
	out, err := exec.Command(openssl, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// osslHasSignedParts refuses a report with no evidence or no signed metadata item: the check would
// find nothing to verify in it.
func osslHasSignedParts(r *ar.AttestationReport) error {
	if len(r.Evidences) == 0 || len(r.Context.Metadata) == 0 {
		return fmt.Errorf("the report carries %d evidences and %d signed metadata items; the check needs at least one of each", len(r.Evidences), len(r.Context.Metadata))
	}
	return nil
}

// osslChainArgs is the openssl verify command of a signer's chain, before the signer's file: root the
// only trusted certificate (no default CA path or store), untrusted, when not empty, the rest of x5c.
func osslChainArgs(root, untrusted string) []string {
	args := []string{"verify", "-no-CApath", "-no-CAstore", "-CAfile", root}
	if untrusted != "" {
		args = append(args, "-untrusted", untrusted)
	}
	return args
}

// ZT-31: the OpenSSL check refuses a report with nothing to verify, and its chain command trusts the
// configured root alone: a certificate issued by a CA planted in the default CA directory
// (SSL_CERT_DIR) is refused with the command's flags and accepted without them, so the plant is live.
func TestOpenSSLCheckBounds(t *testing.T) {
	full := &ar.AttestationReport{Evidences: []ar.Evidence{{}}, Context: ar.Context{Metadata: map[string][]byte{"d": nil}}}
	if err := osslHasSignedParts(full); err != nil {
		t.Errorf("a report with an evidence and a metadata item: %v", err)
	}
	for name, r := range map[string]*ar.AttestationReport{
		"no evidence":      {Context: ar.Context{Metadata: map[string][]byte{"d": nil}}},
		"no metadata item": {Evidences: []ar.Evidence{{}}},
	} {
		if osslHasSignedParts(r) == nil {
			t.Errorf("a report with %s was accepted", name)
		}
	}

	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("openssl not found: %v", err)
	}
	dir := t.TempDir()
	write := func(name string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issue := func(cn string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key, der
	}
	_, _, rootDER := issue("configured root", true, nil, nil)
	planted, plantedKey, plantedDER := issue("planted root", true, nil, nil)
	_, _, leafDER := issue("signer", false, planted, plantedKey)
	root, leaf := write("root.pem", rootDER), write("signer.pem", leafDER)
	store := filepath.Join(dir, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	hash := strings.TrimSpace(osslRun(t, openssl, "x509", "-hash", "-noout", "-in", write("planted.pem", plantedDER)))
	if err := os.Rename(filepath.Join(dir, "planted.pem"), filepath.Join(store, hash+".0")); err != nil {
		t.Fatal(err)
	}
	verify := func(args []string) (string, bool) {
		cmd := exec.Command(openssl, append(args, leaf)...)
		cmd.Env = append(os.Environ(), "SSL_CERT_DIR="+store, "SSL_CERT_FILE="+filepath.Join(dir, "none.pem"))
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err == nil && strings.HasSuffix(strings.TrimSpace(string(out)), ": OK")
	}
	if out, ok := verify([]string{"verify", "-CAfile", root}); !ok {
		t.Fatalf("without the flags the planted CA was not trusted, so the case shows nothing: %s", out)
	}
	if out, ok := verify(osslChainArgs(root, "")); ok {
		t.Errorf("the chain command trusted a CA of the default CA directory: %s", out)
	} else if !strings.Contains(out, "unable to get local issuer certificate") {
		t.Errorf("the chain command refused the certificate for another reason than its missing issuer: %s", out)
	}
}
