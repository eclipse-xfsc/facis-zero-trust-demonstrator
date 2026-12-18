package provision

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/grpcapi"
	"github.com/Fraunhofer-AISEC/cmc/verifier"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ErrNoReport: no attestation report was obtained from cmcd (unreachable, or it failed to
// produce one). Every other error of Check means a report was obtained and rejected.
var ErrNoReport = errors.New("no attestation report from cmcd")

// Evidence is what Check established about a zone's evidence.
type Evidence struct {
	// Aggregate is the measurement value the sw driver signed into the evidence: it differs
	// whenever the measured values differ.
	Aggregate []byte
	// Verified are the template hashes of the verified components, by name: each measured once.
	Verified map[string][]byte
}

// Check is what a zone's gateway does at startup: it obtains a fresh attestation report from
// the zone's cmcd, verifies it against metadataCAs (the evidence signature, its freshness, the
// signed metadata and the reference values in it), and checks that the verified measured values
// are exactly those of the zone configuration z. It fails when cmcd cannot be reached, the report
// does not verify as success, or its measured values differ from z. ctx bounds the wait for cmcd;
// without a deadline Check waits until cmcd answers.
func Check(ctx context.Context, cmcdAddr string, metadataCAs []*x509.Certificate, z *Zone) (*Evidence, error) {
	want, err := z.Measurements()
	if err != nil {
		return nil, err
	}
	report, nonce, err := attest(ctx, cmcdAddr)
	if err != nil {
		return nil, err
	}

	result := verifier.Verify(report, nonce, nil, verifier.PolicyEngineSelect_None, false,
		metadataCAs, nil, "", "", false)
	if result.Summary.Status != ar.StatusSuccess {
		return nil, fmt.Errorf("the report verified as %q (error codes %v)", result.Summary.Status, result.Summary.ErrorCodes)
	}
	verified, err := verifiedComponents(result.Measurements, want)
	if err != nil {
		return nil, err
	}
	aggregate, err := signedAggregate(report)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(aggregate, Aggregate(want)) {
		return nil, fmt.Errorf("the evidence signs %x, the configuration gives %x", aggregate, Aggregate(want))
	}
	return &Evidence{Aggregate: aggregate, Verified: verified}, nil
}

// verifiedComponents are the verified template hashes, by component: each component of the configuration
// once, with the hash the configuration gives, and no other.
func verifiedComponents(results []ar.MeasurementResult, want []Measurement) (map[string][]byte, error) {
	// Every verified event counts: an event measured twice is two results, and refused.
	verified := map[string][]byte{}
	count := 0
	for _, m := range results {
		for _, a := range m.Artifacts {
			if a.Type == "Verified" && a.Success {
				count++
				verified[a.Name] = a.Digest
			}
		}
	}
	if count != len(want) || len(verified) != len(want) {
		return nil, fmt.Errorf("%d events of %d components verified, the configuration has %d components", count, len(verified), len(want))
	}
	for _, m := range want {
		if !bytes.Equal(verified[m.Name], m.TemplateHash) {
			return nil, fmt.Errorf("component %s: verified %x, configured %x", m.Name, verified[m.Name], m.TemplateHash)
		}
	}
	return verified, nil
}

// attest obtains a report over a fresh nonce from the cmcd at addr.
func attest(ctx context.Context, addr string) (report, nonce []byte, err error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrNoReport, addr, err)
	}
	defer func() { _ = conn.Close() }()
	nonce = make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	resp, err := grpcapi.NewCMCServiceClient(conn).Attest(ctx,
		&grpcapi.AttestationRequest{Version: grpcapi.GetVersion(), Nonce: nonce}, grpc.WaitForReady(true))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrNoReport, addr, err)
	}
	return resp.Report, nonce, nil
}

// ErrNoVerdict: the verifying cmcd could not be asked. Every other error of PeerVerify means it
// answered and did not answer success.
var ErrNoVerdict = errors.New("no verdict from the verifying cmcd")

// PeerVerify has the cmcd at verifierAddr verify a fresh report of the cmcd at attesterAddr, the
// way a zone's gateway has its peer's evidence verified: by that cmcd, against that cmcd's own
// roots. It fails when either cmcd cannot be reached or the verdict is not success.
func PeerVerify(ctx context.Context, attesterAddr, verifierAddr string) error {
	report, nonce, err := attest(ctx, attesterAddr)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(verifierAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrNoVerdict, verifierAddr, err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := grpcapi.NewCMCServiceClient(conn).Verify(ctx,
		&grpcapi.VerificationRequest{Version: grpcapi.GetVersion(), Nonce: nonce, Report: report}, grpc.WaitForReady(true))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrNoVerdict, verifierAddr, err)
	}
	// cmcd answers with its verification result as JSON.
	var result ar.AttestationResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return fmt.Errorf("%w: %s: its answer is not a verification result: %w", ErrNoVerdict, verifierAddr, err)
	}
	if result.Summary.Status != ar.StatusSuccess {
		return fmt.Errorf("the cmcd at %s verified the report as %q (error codes %v)", verifierAddr, result.Summary.Status, result.Summary.ErrorCodes)
	}
	return nil
}

// signedAggregate reads the measurement value out of the report's sw evidence. The report has
// been verified, signature included, before this is called. The payload is extracted with CMC's
// own serializer, the parser its verifier used, so the bytes read are the bytes verified.
func signedAggregate(raw []byte) ([]byte, error) {
	s, err := ar.DetectSerialization(raw)
	if err != nil {
		return nil, err
	}
	var report ar.AttestationReport
	if err := s.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	sw, err := ar.NewJsonSerializer() // sw evidence is always JSON (CMC's swdriver)
	if err != nil {
		return nil, err
	}
	var found []byte
	for _, ev := range report.Evidences {
		if ev.Type != ar.TYPE_EVIDENCE_SW {
			continue
		}
		if found != nil {
			return nil, errors.New("the report carries more than one sw evidence")
		}
		payload, err := sw.GetPayload(ev.Data)
		if err != nil {
			return nil, fmt.Errorf("sw evidence: %w", err)
		}
		var e ar.SwEvidence
		if err := sw.Unmarshal(payload, &e); err != nil {
			return nil, fmt.Errorf("sw evidence payload: %w", err)
		}
		found = e.Sha256
		if found == nil {
			found = []byte{}
		}
	}
	if found == nil {
		return nil, errors.New("the report carries no sw evidence")
	}
	return found, nil
}
