package atls_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/grpcapi"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
)

// ZT-31: a receiver verifies a peer's report from the report as received, its configured trust
// roots and its own view of the TLS session (the binding), and from nothing else: the receiver
// below is a listener whose attester holds the zone CA as its only root and has never seen the peer
// (a fresh one per case, so no peer cache answers for the report). The TRAIN input is the gateway's
// PeerVerifier, shown by TestPeerVerifierRejects and the two-zone records.
//
// The genuine report is accepted, and the signer certificates the receiver's attester used are the
// ones the report carries. The report with the chain of a metadata item removed, with a signed
// metadata item removed, or with the evidence's public key removed is refused, the hand-made peer
// sees the connection close, and the receiver's attester names the removed part as the failed check.
//
// A removal changes the report's context, whose SHA-256 the evidence signs; so that the refusal is
// the removed part's and not that of a stale evidence, each altered report is resealed: its evidence
// signed again over the new context with a fresh key placed in the collateral, as a sw evidence's key
// is anchored by the report alone (ADR-0011). The resealed report with nothing removed is accepted.
func TestReportVerifiesFromBoundedInputs(t *testing.T) {
	cases := []struct {
		name   string
		reseal bool
		alter  func(t *testing.T, r *ar.AttestationReport)
		// failing is the receiver's failed checks; none means accepted.
		failing []string
	}{
		{name: "genuine report"},
		{name: "resealed report, nothing removed", reseal: true, alter: func(*testing.T, *ar.AttestationReport) {}},
		{name: "chain of a metadata item removed", reseal: true, alter: boundedWithoutChain,
			failing: []string{"metadata chain"}},
		{name: "signed metadata item removed", reseal: true, alter: boundedWithoutItem,
			failing: []string{"metadata item"}},
		{name: "evidence public key removed", reseal: true, alter: boundedWithoutKey,
			failing: []string{"evidence"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 15*time.Second)
			c := fakeTLSClient(t, ln.Addr().String(), f.a)
			nonce := bindNonce(exporter(t, c), f.a.Cert.Leaf.Raw)
			report := f.a.Report(t, nonce)
			if tc.reseal {
				report = boundedReseal(t, report, tc.alter)
			}
			fakeATLSClient(t, c, report)
			a := <-acc

			// The receiver's own attester on the same report and nonce, as a peer it has not seen.
			res := boundedVerify(t, f.b.StartCmcd(t), report, nonce)
			failing := boundedFailing(res)
			if strings.Join(failing, ", ") != strings.Join(tc.failing, ", ") {
				t.Errorf("the receiver's attester failed %v, expected %v", failing, tc.failing)
			}
			if tc.failing == nil {
				if a.err != nil {
					t.Fatalf("refused: %v", a.err)
				}
				_ = a.conn.Close()
				if !tc.reseal {
					boundedUsedCarriedCerts(t, report, res)
				}
				return
			}
			assertRefusal(t, a.err, atls.ErrNotAttested)
			expectClosed(t, c)
			if a.conn != nil {
				t.Fatal("a refused report returned a channel")
			}
		})
	}
}

// boundedVerify asks the cmcd at addr to verify report against nonce, with no peer named, so its
// peer cache holds nothing for it.
func boundedVerify(t *testing.T, addr string, report, nonce []byte) *ar.AttestationResult {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := grpcapi.NewCMCServiceClient(conn).Verify(ctx,
		&grpcapi.VerificationRequest{Version: grpcapi.GetVersion(), Nonce: nonce, Report: report}, grpc.WaitForReady(true))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var res ar.AttestationResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatalf("verification result: %v", err)
	}
	return &res
}

// boundedFailing names the failed checks of a verification result by the part they concern.
func boundedFailing(res *ar.AttestationResult) []string {
	set := map[string]bool{}
	if res.Freshness.Status == ar.StatusFail {
		set["freshness"] = true
	}
	for _, m := range res.Measurements {
		if m.Summary.Status == ar.StatusFail || m.Freshness.Status == ar.StatusFail {
			set["evidence"] = true
		}
	}
	items := append([]ar.MetadataResult{res.Metadata.ImageDescriptionResult}, res.Metadata.ManifestResults...)
	items = append(items, res.Metadata.UnknownResults...)
	for _, m := range items {
		for _, s := range m.SignatureCheck {
			if s.CertChainCheck.Status == ar.StatusFail {
				set["metadata chain"] = true
			}
			if s.SignCheck.Status == ar.StatusFail {
				set["metadata signature"] = true
			}
		}
	}
	for _, code := range res.Summary.ErrorCodes {
		if code == ar.VerifyMetadata && strings.Contains(res.Summary.Details, "failed to find") {
			set["metadata item"] = true
		}
	}
	if len(set) == 0 && res.Summary.Status == ar.StatusFail {
		set["unattributed: "+res.Summary.Details] = true
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// boundedUsedCarriedCerts checks that the signer certificates the receiver's attester verified are
// the ones carried in the report's metadata.
func boundedUsedCarriedCerts(t *testing.T, report []byte, res *ar.AttestationResult) {
	t.Helper()
	var r ar.AttestationReport
	if err := json.Unmarshal(report, &r); err != nil {
		t.Fatal(err)
	}
	carried := map[string]bool{}
	for _, item := range r.Context.Metadata {
		for _, der := range osslChain(t, osslParseJWS(t, item, true))[:1] {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			carried[c.SerialNumber.Text(16)] = true
		}
	}
	used := 0
	for _, m := range append([]ar.MetadataResult{res.Metadata.ImageDescriptionResult}, res.Metadata.ManifestResults...) {
		for _, s := range m.SignatureCheck {
			if len(s.Certs) == 0 || len(s.Certs[0]) == 0 {
				t.Fatalf("metadata %q: the receiver's attester names no signer certificate", m.Name)
			}
			if !carried[strings.ToLower(strings.TrimLeft(s.Certs[0][0].SerialNumber, "0"))] {
				t.Fatalf("metadata %q: the receiver's attester verified signer %s, which the report does not carry", m.Name, s.Certs[0][0].SerialNumber)
			}
			used++
		}
	}
	if used != len(r.Context.Metadata) {
		t.Fatalf("the receiver's attester verified %d metadata signatures, the report carries %d items", used, len(r.Context.Metadata))
	}
}

// boundedReseal returns report (JSON) with alter applied to its context and its evidence signed
// again over the new context with a fresh key, which replaces the collateral's key.
func boundedReseal(t *testing.T, report []byte, alter func(*testing.T, *ar.AttestationReport)) []byte {
	t.Helper()
	ser, err := ar.NewJsonSerializer()
	if err != nil {
		t.Fatal(err)
	}
	var r ar.AttestationReport
	if err := json.Unmarshal(report, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Evidences) != 1 || len(r.Context.Collateral) != 1 || r.Evidences[0].Type != ar.TYPE_EVIDENCE_SW {
		t.Fatalf("not a report with one sw evidence: %d evidences, %d collaterals", len(r.Evidences), len(r.Context.Collateral))
	}
	var old osslJWS
	if err := json.Unmarshal(r.Evidences[0].Data, &old); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(old.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var ev ar.SwEvidence
	if err := json.Unmarshal(payload, &ev); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r.Context.Collateral[0].Key = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	alter(t, &r)

	ev.Nonce, err = r.PrepareContext(ser, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := s.Sign(signed)
	if err != nil {
		t.Fatal(err)
	}
	r.Evidences[0].Data = []byte(obj.FullSerialize())
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// boundedFirstItem is the digest of the report's first metadata item in digest order.
func boundedFirstItem(t *testing.T, r *ar.AttestationReport) string {
	t.Helper()
	if len(r.Context.Digests) == 0 {
		t.Fatal("the report names no metadata")
	}
	d := append([]string(nil), r.Context.Digests...)
	sort.Strings(d)
	return d[0]
}

// boundedWithoutChain removes the x5c header from one metadata item. The signature bytes are kept;
// the receiver's attester stops at the missing chain and reports the chain check as failed.
func boundedWithoutChain(t *testing.T, r *ar.AttestationReport) {
	t.Helper()
	d := boundedFirstItem(t, r)
	var j osslJWS
	if err := json.Unmarshal(r.Context.Metadata[d], &j); err != nil {
		t.Fatal(err)
	}
	h := osslHeader(t, j)
	raw, err := json.Marshal(map[string]string{"alg": h.Alg})
	if err != nil {
		t.Fatal(err)
	}
	j.Protected = base64.RawURLEncoding.EncodeToString(raw)
	item, err := json.Marshal(map[string]string{"protected": j.Protected, "payload": j.Payload, "signature": j.Signature})
	if err != nil {
		t.Fatal(err)
	}
	r.Context.Metadata[d] = item
}

// boundedWithoutItem removes one signed metadata item; the report still names its digest.
func boundedWithoutItem(t *testing.T, r *ar.AttestationReport) {
	t.Helper()
	delete(r.Context.Metadata, boundedFirstItem(t, r))
}

// boundedWithoutKey removes the evidence's public key from the collateral.
func boundedWithoutKey(t *testing.T, r *ar.AttestationReport) {
	t.Helper()
	if len(r.Context.Collateral[0].Key) == 0 {
		t.Fatal("the collateral carries no key")
	}
	r.Context.Collateral[0].Key = nil
}
