package provision

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/go-jose/go-jose/v4"
)

// The files of a zone's signed material, as the pipeline's signing step writes them: the two
// signed metadata documents the zone's cmcd is given, and the measurement log it reads.
const (
	ManifestFile         = "manifest.json"
	ImageDescriptionFile = "image-description.json"
	MeasurementLogFile   = "measurements.json"
)

// ErrMaterialUnreadable: the material could not be read at all (a missing directory or file, no
// permission). Every other error of VerifyMaterial means the material was read and refused.
var ErrMaterialUnreadable = errors.New("the material cannot be read")

// Material is what VerifyMaterial established about a zone's signed material.
type Material struct {
	// SignedAt is when the two documents were signed.
	SignedAt time.Time
	// NotAfter is when the zone's evidence stops verifying with this material: the end of the
	// documents' validity or, when it comes first, the expiry of a certificate of their signers'
	// chains.
	NotAfter time.Time
}

// VerifyMaterial checks a zone's signed material in dir before it is delivered to the zone. Both
// metadata documents must be signed by a certificate chaining to roots, carry the same signing time,
// be valid at now, and carry exactly what the zone configuration z renders at that signing time; the
// measurement log must be the one z renders. Material signed for another configuration, signed
// outside roots, expired, or edited after signing is refused, so what reaches the zone is what
// Git holds and the pipeline signed.
//
// now governs the documents' own validity. The signers' certificate chains are verified by CMC at
// the present time, whatever now is: a caller asking about another moment learns nothing about
// the chains at that moment, only that NotAfter does not lie beyond their expiry.
func VerifyMaterial(dir string, roots []*x509.Certificate, z *Zone, now time.Time) (*Material, error) {
	if len(roots) == 0 {
		return nil, errors.New("no metadata CA to verify against")
	}
	ser, err := ar.NewJsonSerializer()
	if err != nil {
		return nil, err
	}
	var m Material
	for _, name := range []string{ManifestFile, ImageDescriptionFile} {
		raw, err := readMaterial(dir, name)
		if err != nil {
			return nil, err
		}
		result, payload, ok := ser.Verify(raw, roots)
		if !ok || result.Summary.Status != ar.StatusSuccess {
			return nil, fmt.Errorf("%s: the signature does not verify against the metadata CA (error codes %v)", name, signatureErrors(result))
		}
		chainEnd, err := chainNotAfter(raw, roots)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var info ar.Metadata
		if err := json.Unmarshal(payload, &info); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		signedAt, err := time.Parse(time.RFC3339, info.Version)
		if err != nil {
			return nil, fmt.Errorf("%s: its version is not a signing time: %w", name, err)
		}
		rendered, err := z.Metadata(signedAt)
		if err != nil {
			return nil, err
		}
		same, err := sameJSON(payload, rendered[name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if !same {
			return nil, fmt.Errorf("%s: it is not what the configuration of zone %s renders", name, z.Zone)
		}
		// The rendered document carries the validity, so it is the one just compared.
		notAfter := signedAt.AddDate(0, 0, z.ValidityDays)
		if now.Before(signedAt) || !now.Before(notAfter) {
			return nil, fmt.Errorf("%s: valid from %s to %s, not at %s", name,
				signedAt.Format(time.RFC3339), notAfter.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}
		if !now.Before(chainEnd) {
			return nil, fmt.Errorf("%s: a certificate of its signer's chain expired at %s", name, chainEnd.UTC().Format(time.RFC3339))
		}
		// One signing step signs both documents at one time; two times are two signings mixed.
		if !m.SignedAt.IsZero() && !signedAt.Equal(m.SignedAt) {
			return nil, fmt.Errorf("%s: signed at %s, the manifest at %s: the two documents are not of one signing",
				name, signedAt.Format(time.RFC3339), m.SignedAt.Format(time.RFC3339))
		}
		m.SignedAt = signedAt
		for _, end := range []time.Time{notAfter, chainEnd} {
			if m.NotAfter.IsZero() || end.Before(m.NotAfter) {
				m.NotAfter = end
			}
		}
	}

	log, err := readMaterial(dir, MeasurementLogFile)
	if err != nil {
		return nil, err
	}
	want, err := z.MeasurementLog()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(bytes.TrimSpace(log), bytes.TrimSpace(want)) {
		return nil, fmt.Errorf("%s: it is not the measurement log the configuration of zone %s renders", MeasurementLogFile, z.Zone)
	}
	return &m, nil
}

// readMaterial reads one file of the material; a file that cannot be read is ErrMaterialUnreadable.
func readMaterial(dir, name string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMaterialUnreadable, err)
	}
	return raw, nil
}

// chainNotAfter is the earliest expiry among the certificates of the chains a signed document's
// signers present, each verified against roots as CMC verifies them (any key usage, the present
// time). The document's signatures have been verified before this is called.
func chainNotAfter(signed []byte, roots []*x509.Certificate) (time.Time, error) {
	jws, err := jose.ParseSigned(string(signed), []jose.SignatureAlgorithm{jose.RS256, jose.RS512, jose.ES256, jose.ES384, jose.ES512})
	if err != nil {
		return time.Time{}, err
	}
	pool := x509.NewCertPool()
	for _, c := range roots {
		pool.AddCert(c)
	}
	var end time.Time
	for _, sig := range jws.Signatures {
		chains, err := sig.Protected.Certificates(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil {
			return time.Time{}, err
		}
		// The first chain is the one CMC takes the verifying key from.
		for _, c := range chains[0] {
			if end.IsZero() || c.NotAfter.Before(end) {
				end = c.NotAfter
			}
		}
	}
	if end.IsZero() {
		return time.Time{}, errors.New("no signer certificate")
	}
	return end, nil
}

// signatureErrors collects the error codes of a failed metadata verification.
func signatureErrors(r ar.MetadataResult) []ar.ErrorCode {
	codes := append([]ar.ErrorCode{}, r.Summary.ErrorCodes...)
	for _, s := range r.SignatureCheck {
		codes = append(codes, s.CertChainCheck.ErrorCodes...)
		codes = append(codes, s.SignCheck.ErrorCodes...)
	}
	return codes
}

// sameJSON reports whether two documents hold the same JSON value, whatever their layout.
func sameJSON(a, b []byte) (bool, error) {
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &y); err != nil {
		return false, err
	}
	return reflect.DeepEqual(x, y), nil
}
