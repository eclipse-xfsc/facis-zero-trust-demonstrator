package bdd

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cucumber/godog"
)

// ZT-49 (Micro-Segmentation) in the cluster mode, decided from the records of
// scripts/verify-plane-separation/verify.sh run on installed zones, named by
//
//	BDD_PLANE_RECORDS  the runs' directories (evidence.md, matrix.csv, environment.json), comma-separated
//
// The trust zones are the plane namespaces (ztd.facis.io/plane=data and =management). Each record must
// come from a clean tree on a final trust domain, with every check of the run passed and its matrix held
// in both directions (decidePlaneMatrix). From the matrix:
//   - permitted traffic inspected and authorized: every legitimate caller served 200 over mutual TLS and
//     counted by its proxy to the destination's SPIFFE ID, and every impostor (the row's labels, another
//     identity) refused 403 by the destination's proxy with a denial line naming both SPIFFE IDs;
//   - unauthorized lateral movement blocked and logged: every network-layer refusal carries the policy
//     drop Hubble recorded for the flow, and every mesh-layer refusal (behind a probe-scoped opening)
//     carries the proxy's denial line or, for a caller without an identity, the reset under STRICT; the
//     same attempt without the opening is a network-layer refusal with its Hubble drop.
//
// Each record is decided on its own: one zone's plane namespaces are the trust zones. In the cluster
// dry run every step is skipped.

type planeRecord struct {
	dir   string
	lines []map[string]string
}

func readPlaneRecord(dir string) (*planeRecord, error) {
	r := &planeRecord{dir: dir}
	var env struct {
		Dirty *bool `json:"dirty"`
		Zone  struct {
			TrustDomainInterim *bool `json:"trustDomainInterim"`
		} `json:"zone"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if env.Dirty == nil || *env.Dirty || env.Zone.TrustDomainInterim == nil || *env.Zone.TrustDomainInterim {
		return nil, fmt.Errorf("%s/environment.json: not a clean tree on a final trust domain", dir)
	}
	evidence, err := os.ReadFile(filepath.Join(dir, "evidence.md"))
	if err != nil {
		return nil, err
	}
	if i := strings.Index(string(evidence), "**FAIL**"); i >= 0 {
		line, _, _ := strings.Cut(string(evidence[i:]), "\n")
		return nil, fmt.Errorf("%s/evidence.md: a check failed: %s", dir, line)
	}
	f, err := os.Open(filepath.Join(dir, "matrix.csv"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if _, err := decidePlaneMatrix(f); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	for _, rec := range records[1:] {
		l := map[string]string{}
		for i, c := range planeMatrixColumns {
			l[c] = rec[i]
		}
		r.lines = append(r.lines, l)
	}
	return r, nil
}

var (
	spiffeID      = regexp.MustCompile(`spiffe://[^"\s]+`)
	podOfService  = regexp.MustCompile(`^(\S+)/(\S+) \((\S+)\)$`)
	hubbleDropped = "Policy denied DROPPED"
)

func (r *planeRecord) fail(l map[string]string, what string) error {
	return fmt.Errorf("%s: %s from %s, %s -> %s:%s: %s", r.dir, l["row"], l["namespace"], l["probe"], l["destination"], l["port"], what)
}

// authorized: the permitted lanes are served over mutual TLS to the destination's identity, and the
// destination's proxy inspects the caller's identity: an impostor with the lane's labels is refused.
func (r *planeRecord) authorized() error {
	var errs []error
	served, refused := 0, 0
	for _, l := range r.lines {
		switch {
		case l["probe"] == "legitimate caller":
			served++
			if l["verdict"] != "pass" || l["layer"] != "control channel" || !strings.HasPrefix(l["outcome"], "200") ||
				!strings.Contains(l["evidence"], "counted") || !spiffeID.MatchString(l["evidence"]) {
				errs = append(errs, r.fail(l, "not served over mutual TLS to the destination's identity"))
			}
		case strings.HasPrefix(l["probe"], "impostor") && l["verdict"] != "n/a":
			refused++
			if l["verdict"] != "pass" || l["layer"] != "mesh" || !strings.Contains(l["outcome"], "403") ||
				!strings.Contains(l["evidence"], "rbac_access_denied") || len(spiffeID.FindAllString(l["evidence"], -1)) < 2 {
				errs = append(errs, r.fail(l, "the impostor was not refused with a denial line naming both identities"))
			}
		}
	}
	if served == 0 || refused == 0 {
		errs = append(errs, fmt.Errorf("%s: %d legitimate caller(s), %d impostor(s): both are needed", r.dir, served, refused))
	}
	return errors.Join(errs...)
}

// blockedAndLogged: every refusal of the network layer carries Hubble's drop; every refusal of the mesh
// layer carries the proxy's denial line (or, without an identity, the reset under STRICT) and the same
// attempt without the probe-scoped opening is dropped by the network with Hubble's drop.
func (r *planeRecord) blockedAndLogged() error {
	var errs []error
	dropped := map[string]bool{}
	key := func(l map[string]string, dest string) string {
		return strings.Join([]string{l["row"], l["namespace"], dest, l["port"]}, "|")
	}
	unlabelled, reverse := 0, 0
	for _, l := range r.lines {
		if l["layer"] != "network" || l["verdict"] != "pass" {
			continue
		}
		if !strings.HasPrefix(l["outcome"], "denied(") || !strings.Contains(l["evidence"], hubbleDropped) {
			errs = append(errs, r.fail(l, "not refused with the drop Hubble recorded"))
			continue
		}
		if strings.HasPrefix(l["probe"], "unlabelled") {
			unlabelled++
		}
		if l["row"] == reverseRow {
			reverse++
		}
		dropped[key(l, l["destination"])] = true
		if m := podOfService.FindStringSubmatch(l["destination"]); m != nil {
			dropped[key(l, m[1]+"/"+m[2])], dropped[key(l, m[1]+"/"+m[3])] = true, true
		}
	}
	mesh := 0
	for _, l := range r.lines {
		if l["layer"] != "mesh" || l["verdict"] != "pass" || strings.HasPrefix(l["probe"], "impostor") {
			continue
		}
		mesh++
		denial := strings.Contains(l["evidence"], "rbac_access_denied") && len(spiffeID.FindAllString(l["evidence"], -1)) >= 2
		reset := strings.HasPrefix(l["probe"], "plain text") && strings.HasPrefix(l["outcome"], "denied(5") && strings.Contains(l["evidence"], "STRICT")
		if !denial && !reset {
			errs = append(errs, r.fail(l, "refused by the mesh without a denial line or the reset under STRICT"))
		}
		if !dropped[key(l, l["destination"])] {
			errs = append(errs, r.fail(l, "no network-layer drop with Hubble's line for the same attempt"))
		}
	}
	if unlabelled == 0 || reverse == 0 || mesh == 0 {
		errs = append(errs, fmt.Errorf("%s: %d unlabelled caller(s), %d management -> data drop(s), %d mesh refusal(s): each is needed", r.dir, unlabelled, reverse, mesh))
	}
	return errors.Join(errs...)
}

func readPlaneRecords(list string) ([]*planeRecord, error) {
	if list == "" {
		return nil, errors.New("the row needs BDD_PLANE_RECORDS, the run directories of scripts/verify-plane-separation/verify.sh")
	}
	var records []*planeRecord
	for _, dir := range strings.Split(list, ",") {
		if dir = strings.TrimSpace(dir); !filepath.IsAbs(dir) {
			dir = repoPath(dir)
		}
		r, err := readPlaneRecord(dir)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}

func registerMicroSegmentationRows(ctx *godog.ScenarioContext, dryRun bool) {
	var records []*planeRecord
	skip := func(f func() error) func() error {
		return func() error {
			if dryRun {
				return godog.ErrSkip
			}
			return f()
		}
	}
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) { records = nil; return c, nil })
	ctx.Step(exact("workloads in separate policy-defined trust zones"), skip(func() (err error) {
		records, err = readPlaneRecords(os.Getenv("BDD_PLANE_RECORDS"))
		return err
	}))
	// readPlaneRecord holds each matrix to both directions, authorized and unauthorized attempts alike.
	ctx.Step(exact("authorized and unauthorized east-west connections are attempted"), skip(func() error { return nil }))
	ctx.Step(exact("permitted zone-to-zone traffic is inspected and authorized AND unauthorized lateral movement is blocked and logged."), skip(func() error {
		var errs []error
		for _, r := range records {
			errs = append(errs, r.authorized(), r.blockedAndLogged())
		}
		return errors.Join(errs...)
	}))
}
