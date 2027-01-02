// Command attestation-provision provisions a zone's mock attestation evidence from its
// configuration in Git (deployment/attestation/<zone>.json, ADR-0011 class 3).
//
//	attestation-provision render --zone FILE --out DIR [--signed-at RFC3339]
//	attestation-provision verify --zone FILE --dir DIR --ca FILE...
//	attestation-provision check  --zone FILE --cmcd ADDR --ca FILE... [--peer-cmcd ADDR]
//	attestation-provision record --zone FILE --component NAME --image REF@sha256:HEX --identity STRING --commit SHA [--publication UUID]
//	attestation-provision rootfs --image-archive FILE --digest sha256:HEX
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
// record prints the measurement record (docs/contracts/measurement-record.v1.schema.json) of one
// component of the zone, the input of the TRAIN publication step (scripts/train-publish): its
// template hash with the two halves it is built from, computed by the same code that renders the
// reference values the pipeline signs, so TRAIN and cmcd hold one computation (ADR-0011 § 4). The
// image digest and the identity the peer's gateway resolves (the entry's ServiceTypeIdentifier) are
// the deployment's, given by the caller. Every record made is for one publication and one deployment, which
// its publication, a new UUID each time, tells from every other of the same measurement.
//
// rootfs prints the root filesystem digest (rootfs_sha256 of a zone file, rootfsSha256 of a
// record) of the image named by --digest, from FILE: an OCI image layout in a tar whose index.json
// names that digest, as `oras copy --to-oci-layout REPOSITORY@DIGEST DIR` writes it from the
// registry (tarred), or `docker save` with the containerd image store. A `docker save` from Docker's
// classic image store is refused: its index.json names a manifest Docker generates for the
// uncompressed layers it keeps, not the registry's manifest the digest names, and the registry's
// digest cannot be recomputed from it. It refuses an archive that does not hold that image, applies the image's layers in order into a
// new directory with the owners, modes, extended attributes and whiteouts they carry, and measures
// the tree with CMC's own rootfs measurement. The tree is under a private directory it creates in
// the temporary directory ($TMPDIR, default /tmp) and then reaches only through an open handle
// (which needs /proc); it is removed afterwards. provision.MeasureImage says what it checks and
// the limit where another user may rename entries of $TMPDIR: run it with a TMPDIR only root can
// modify. It must run as root, on Linux. On macOS the command builds (arm64 and amd64, cross-built
// and vetted from Linux, never run on a Mac) and refuses rootfs with exit status 1; its other
// subcommands are not affected. Other systems are not supported and were not checked. It measures
// the image, not a running container.
//
// Exit status: 0 on success; 2 when check obtained a report and it was rejected (verification
// failed, or its measured values differ from the configuration) or verify read the material and
// refused it, or rootfs was given an archive of another image; 3 when no report could be obtained
// from cmcd; 1 for a usage or configuration error, material that cannot be read, or a peer cmcd
// that cannot be asked.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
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
	case "record":
		err = record(os.Args[2:], time.Now())
	case "rootfs":
		err = rootfs(os.Args[2:])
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
		"       attestation-provision check --zone FILE --cmcd ADDR --ca FILE... [--peer-cmcd ADDR]\n"+
		"       attestation-provision record --zone FILE --component NAME --image REF@sha256:HEX --identity STRING --commit SHA [--publication UUID]\n"+
		"       attestation-provision rootfs --image-archive FILE --digest sha256:HEX   (Linux only)")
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

// The grammar measurement-record.v1 holds the caller-given references to.
var (
	imageRef       = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)
	commitRef      = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	publicationRef = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	// The record contract's name rule (docs/contracts/measurement-record.v1.schema.json), stricter
	// than the zone file's DNS labels: a name must start with a letter.
	recordName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

func record(args []string, now time.Time) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	zoneFile := fs.String("zone", "", "the zone's configuration in Git")
	component := fs.String("component", "", "the measured component, as the zone file names it")
	image := fs.String("image", "", "the component's image, by digest")
	identity := fs.String("identity", "", "the identity the peer's gateway resolves in TRAIN (ServiceTypeIdentifier)")
	commit := fs.String("commit", "", "the repository commit the zone file comes from")
	publication := fs.String("publication", "", "the UUID of the one publication the record is for (default: a new random one)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zoneFile == "" || *component == "" || *image == "" || *identity == "" || *commit == "" || fs.NArg() != 0 {
		return errors.New("record needs --zone, --component, --image, --identity and --commit")
	}
	if !imageRef.MatchString(*image) {
		return fmt.Errorf("--image %q is not a reference by digest (name@sha256:<64 hex>)", *image)
	}
	if !commitRef.MatchString(*commit) {
		return fmt.Errorf("--commit %q is not a commit hash", *commit)
	}
	if *publication == "" {
		*publication = newUUID()
	}
	if !publicationRef.MatchString(*publication) {
		return fmt.Errorf("--publication %q is not a UUID in lower case", *publication)
	}
	z, err := provision.Load(*zoneFile)
	if err != nil {
		return err
	}
	if !recordName.MatchString(z.Zone) || !recordName.MatchString(*component) {
		return fmt.Errorf("zone %q or component %q does not start with a letter, as a measurement record needs", z.Zone, *component)
	}
	ms, err := z.Measurements()
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Name != *component {
			continue
		}
		type measurement struct {
			Type         string `json:"type"`
			Value        string `json:"value"`
			ConfigSha256 string `json:"configSha256"`
			RootfsSha256 string `json:"rootfsSha256"`
		}
		type source struct {
			Commit     string `json:"commit"`
			Tool       string `json:"tool"`
			ProducedAt string `json:"producedAt"`
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Component             string      `json:"component"`
			Zone                  string      `json:"zone"`
			ServiceTypeIdentifier string      `json:"serviceTypeIdentifier"`
			Image                 string      `json:"image"`
			Measurement           measurement `json:"measurement"`
			Publication           string      `json:"publication"`
			Source                source      `json:"source"`
		}{m.Name, z.Zone, *identity, *image,
			measurement{"TEEM-sha256", fmt.Sprintf("%x", m.TemplateHash), fmt.Sprintf("%x", m.ConfigSha256), fmt.Sprintf("%x", m.RootfsSha256)},
			*publication,
			source{*commit, tool(), now.UTC().Format(time.RFC3339)}})
	}
	return fmt.Errorf("zone %s has no component %s", z.Zone, *component)
}

// newUUID is a random UUID (version 4).
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// tool names the measuring code: this command and the CMC version it computes with.
func tool() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/Fraunhofer-AISEC/cmc" {
				return "attestation-provision (cmc " + d.Version + ")"
			}
		}
	}
	return "attestation-provision"
}

func rootfs(args []string) error {
	fs := flag.NewFlagSet("rootfs", flag.ContinueOnError)
	archive := fs.String("image-archive", "", "the image: an OCI image layout tar whose index.json names --digest (oras copy --to-oci-layout, tarred; docker save from a classic image store is refused)")
	digest := fs.String("digest", "", "the digest the image is pinned by, sha256:<hex>")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *archive == "" || *digest == "" || fs.NArg() != 0 {
		return errors.New("rootfs needs --image-archive and --digest")
	}
	sum, err := provision.MeasureImage(*archive, *digest)
	if errors.Is(err, provision.ErrNotTheImage) {
		return checkFailed{err}
	}
	if err != nil {
		return err
	}
	_, err = fmt.Printf("%x\n", sum)
	return err
}
