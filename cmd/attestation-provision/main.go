// Command attestation-provision provisions a zone's mock attestation evidence from its
// configuration in Git (deployment/attestation/<zone>.json, ADR-0011 class 3).
//
//	attestation-provision render --zone FILE --out DIR [--signed-at RFC3339]
//	attestation-provision verify --zone FILE --dir DIR --ca FILE...
//	attestation-provision check  --zone FILE --cmcd ADDR --ca FILE... [--peer-cmcd ADDR]
//
// render writes, under DIR: unsigned/manifest.json and unsigned/image-description.json, the
// reference values the pipeline signs (CMC's metatool) and the zone's cmcd is given;
// measurements.json, the container measurement log the zone's cmcd reads (ctrLog); and
// expected.json, each component's template hash and the aggregate the evidence must sign.
//
// verify is what delivery runs before a zone receives its signed material (DIR holds the signed
// manifest.json and image-description.json and measurements.json): both documents must be signed
// under the metadata CAs, at one time, be valid now, and carry exactly what the configuration
// renders; the measurement log must be the configuration's, and expected.json, when DIR holds one,
// must be the file render writes for the configuration. It prints the zone, the signing time, the
// end of validity and the aggregate as JSON.
//
// check is the startup check of a zone's gateway: it obtains a fresh report from the zone's cmcd,
// verifies it against the metadata CAs, and requires its measured values to be those of the
// configuration. It prints what it verified as JSON. With --peer-cmcd it then has a fresh report
// of the zone's cmcd verified by the cmcd at that address, with that cmcd's own roots, as the
// gateway of a peer zone would.
//
// Exit status: 0 on success; 2 when check obtained a report and it was rejected (verification
// failed, or its measured values differ from the configuration) or verify read the material and
// refused it; 3 when no report could be obtained from cmcd; 1 for a usage or configuration error,
// material that cannot be read, or a peer cmcd that cannot be asked.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "render":
		err = render(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	default:
		usage()
	}
	if code := exitCode(err); code != 0 {
		fmt.Fprintln(os.Stderr, "attestation-provision:", err)
		os.Exit(code)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: attestation-provision render --zone FILE --out DIR [--signed-at RFC3339]\n"+
		"       attestation-provision verify --zone FILE --dir DIR --ca FILE...\n"+
		"       attestation-provision check --zone FILE --cmcd ADDR --ca FILE... [--peer-cmcd ADDR]")
	os.Exit(1)
}

type checkFailed struct{ error }

func (e checkFailed) Unwrap() error { return e.error }

// exitCode is the exit status for an error of render, verify or check.
func exitCode(err error) int {
	var failed checkFailed
	switch {
	case err == nil:
		return 0
	case errors.Is(err, provision.ErrNoReport):
		return 3
	case errors.As(err, &failed):
		return 2
	}
	return 1
}

// expected is what the evidence of a zone must carry: written by render, printed by check.
type expected struct {
	Zone       string            `json:"zone"`
	Components map[string]string `json:"template_hashes"`
	Aggregate  string            `json:"aggregate"`
}

// expectedOf is what the evidence of zone z must carry.
func expectedOf(z *provision.Zone) (expected, error) {
	ms, err := z.Measurements()
	if err != nil {
		return expected{}, err
	}
	exp := expected{Zone: z.Zone, Components: map[string]string{}, Aggregate: fmt.Sprintf("%x", provision.Aggregate(ms))}
	for _, m := range ms {
		exp.Components[m.Name] = fmt.Sprintf("%x", m.TemplateHash)
	}
	return exp, nil
}

// expectedFile is where render writes, and verify reads, what the evidence must carry.
const expectedFile = "expected.json"

func render(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	zoneFile := fs.String("zone", "", "the zone's configuration in Git")
	out := fs.String("out", "", "output directory")
	signedAt := fs.String("signed-at", "", "the signing time, RFC 3339 (default now)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zoneFile == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("render needs --zone and --out")
	}
	at := time.Now()
	if *signedAt != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *signedAt); err != nil {
			return fmt.Errorf("--signed-at: %w", err)
		}
	}
	z, err := provision.Load(*zoneFile)
	if err != nil {
		return err
	}
	metadata, err := z.Metadata(at)
	if err != nil {
		return err
	}
	log, err := z.MeasurementLog()
	if err != nil {
		return err
	}
	exp, err := expectedOf(z)
	if err != nil {
		return err
	}
	expJSON, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		return err
	}
	files := map[string][]byte{provision.MeasurementLogFile: log, expectedFile: expJSON}
	for name, data := range metadata {
		files[filepath.Join("unsigned", name)] = data
	}
	for name, data := range files {
		path := filepath.Join(*out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}

type caFlags []string

func (c *caFlags) String() string     { return strings.Join(*c, ",") }
func (c *caFlags) Set(v string) error { *c = append(*c, v); return nil }

// loadCAs reads the metadata CA certificates of the --ca files (PEM).
func loadCAs(files []string) ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			roots = append(roots, cert)
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no CA certificate in --ca")
	}
	return roots, nil
}

// verified is what verify prints about material it accepted.
type verified struct {
	Zone      string `json:"zone"`
	SignedAt  string `json:"signed_at"`
	NotAfter  string `json:"not_after"`
	Aggregate string `json:"aggregate"`
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	zoneFile := fs.String("zone", "", "the zone's configuration in Git")
	dir := fs.String("dir", "", "the zone's signed material")
	var cas caFlags
	fs.Var(&cas, "ca", "a metadata CA certificate (PEM); repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zoneFile == "" || *dir == "" || len(cas) == 0 || fs.NArg() != 0 {
		return errors.New("verify needs --zone, --dir and at least one --ca")
	}
	z, err := provision.Load(*zoneFile)
	if err != nil {
		return err
	}
	roots, err := loadCAs(cas)
	if err != nil {
		return err
	}
	m, err := provision.VerifyMaterial(*dir, roots, z, time.Now())
	if errors.Is(err, provision.ErrMaterialUnreadable) {
		return err
	}
	if err != nil {
		return checkFailed{err}
	}
	want, err := expectedOf(z)
	if err != nil {
		return err
	}
	// The expected values travel with the material and are published with a release: when they
	// are there, they must be the configuration's.
	raw, err := os.ReadFile(filepath.Join(*dir, expectedFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("%w: %w", provision.ErrMaterialUnreadable, err)
	default:
		// The file render writes, byte for byte but for surrounding white space: a document that
		// merely decodes to the same values (other key case, a repeated key, trailing data) is not it.
		rendered, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			return err
		}
		if !bytes.Equal(bytes.TrimSpace(raw), rendered) {
			return checkFailed{fmt.Errorf("%s: it is not the expected values the configuration of zone %s renders", expectedFile, z.Zone)}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(verified{
		Zone: z.Zone, SignedAt: m.SignedAt.UTC().Format(time.RFC3339), NotAfter: m.NotAfter.UTC().Format(time.RFC3339),
		Aggregate: want.Aggregate,
	})
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	zoneFile := fs.String("zone", "", "the zone's configuration in Git")
	cmcd := fs.String("cmcd", "", "the zone's cmcd, host:port")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to wait for cmcd")
	peer := fs.String("peer-cmcd", "", "a cmcd, host:port, that must verify the zone's evidence with its own roots")
	var cas caFlags
	fs.Var(&cas, "ca", "a metadata CA certificate (PEM); repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zoneFile == "" || *cmcd == "" || len(cas) == 0 || fs.NArg() != 0 {
		return errors.New("check needs --zone, --cmcd and at least one --ca")
	}
	z, err := provision.Load(*zoneFile)
	if err != nil {
		return err
	}
	roots, err := loadCAs(cas)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	ev, err := provision.Check(ctx, *cmcd, roots, z)
	if err != nil {
		return checkFailed{err}
	}
	out := expected{Zone: z.Zone, Components: map[string]string{}, Aggregate: fmt.Sprintf("%x", ev.Aggregate)}
	for name, h := range ev.Verified {
		out.Components[name] = fmt.Sprintf("%x", h)
	}
	if *peer != "" {
		err := provision.PeerVerify(ctx, *cmcd, *peer)
		if errors.Is(err, provision.ErrNoVerdict) {
			return err
		}
		if err != nil {
			return checkFailed{err}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
