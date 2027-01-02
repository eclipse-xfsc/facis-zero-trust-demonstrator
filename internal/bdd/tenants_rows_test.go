package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cucumber/godog"
)

// ZT-53 (Multi-Tenancy and Tenant Isolation) in the cluster mode, decided from the record of one run of
// scripts/verify-tenants/verify.sh (--kind, or --live with the tenant guards installed), named by
//
//	BDD_TENANTS_RECORD  the run's --out directory: verdict.txt, cases.tsv and the record of each case
//
// The row needs both tenants' guards: own-tenant access must be shown to follow the authorization
// policy, not only to pass the network. A record without them (zone A's of 22 Nov) is refused.
// In the cluster dry run every step is skipped.
var tenants = [2]string{"tenant-a", "tenant-b"}

// tenantCase is one line of cases.tsv: case, from, to, layer, expected, observed.
type tenantCase struct{ name, from, to, layer, expected, observed string }

type tenantRecord struct {
	dir   string
	cases []tenantCase
}

func readTenantRecord(dir string) (*tenantRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_TENANTS_RECORD, the --out directory of scripts/verify-tenants/verify.sh")
	}
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	// A note appended after the verdict (the record's address masking) is not part of the result.
	result := verdict
	for len(result) > 0 && strings.HasPrefix(result[len(result)-1], "# ") {
		result = result[:len(result)-1]
	}
	if len(result) == 0 || result[len(result)-1] != "verdict: PASS" {
		return nil, fmt.Errorf("%s: the tenant proof did not pass", dir)
	}
	for _, line := range verdict {
		if strings.HasPrefix(line, "FAIL") {
			return nil, fmt.Errorf("%s: %s", dir, line)
		}
	}
	lines, err := readLines(filepath.Join(dir, "cases.tsv"))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 || lines[0] != "case\tfrom\tto\tlayer\texpected\tobserved" {
		return nil, fmt.Errorf("%s/cases.tsv: the header is not the verifier's", dir)
	}
	r := &tenantRecord{dir: dir}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			return nil, fmt.Errorf("%s/cases.tsv: %q", dir, line)
		}
		r.cases = append(r.cases, tenantCase{f[0], f[1], f[2], f[3], f[4], f[5]})
	}
	return r, nil
}

// has checks that one line of cases.tsv names the case with the expected and the observed outcome.
func (r *tenantRecord) has(name, from, to, layer, expected, observed string) error {
	for _, c := range r.cases {
		if c.name == name && c.from == from && c.to == to && c.layer == layer {
			if c.expected != expected || c.observed != observed {
				return fmt.Errorf("%s/cases.tsv: %s from %s to %s (%s): expected %s, observed %s; want %s, %s", r.dir, name, from, to, layer, c.expected, c.observed, expected, observed)
			}
			return nil
		}
	}
	return fmt.Errorf("%s/cases.tsv: no case %s from %s to %s (%s)", r.dir, name, from, to, layer)
}

// holds checks that a record file holds every fragment.
func (r *tenantRecord) holds(file string, fragments ...string) error {
	raw, err := os.ReadFile(filepath.Join(r.dir, file))
	if err != nil {
		return err
	}
	for _, f := range fragments {
		if !strings.Contains(string(raw), f) {
			return fmt.Errorf("%s/%s holds no %q", r.dir, file, f)
		}
	}
	return nil
}

// guardEvent reads a guard or policy decision event the record kept.
func (r *tenantRecord) guardEvent(file string) (state, code, rule, tenant string, err error) {
	raw, err := os.ReadFile(filepath.Join(r.dir, file))
	if err != nil {
		return "", "", "", "", err
	}
	var p struct {
		Payload struct {
			State      string `json:"state"`
			ReasonCode string `json:"reason_code"`
			RuleID     string `json:"rule_id"`
			Tenant     string `json:"tenant"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", "", "", "", fmt.Errorf("%s/%s: %w", r.dir, file, err)
	}
	return p.Payload.State, p.Payload.ReasonCode, p.Payload.RuleID, p.Payload.Tenant, nil
}

// own: each tenant reaches its own data, credentials and policy configuration, and its member passes
// its own guard, whose decision and the policy's carry the tenant and name the rule that allowed it.
func (r *tenantRecord) own() error {
	for _, t := range tenants {
		checks := []error{
			r.has("data-own", t, t, "-", "allowed", "200"),
			r.holds("data-own-"+t+".http", `"tenant":"`+t+`"`, "HTTP_CODE=200"),
			r.has("credentials-own", t, t, "api", "allowed", "200"),
			r.has("policy-own", t, t, "api", "allowed", "200"),
			r.has("guard-own", t, t, "policy", "allowed", "200"),
			r.holds("guard-"+t+"-to-"+t+".http", "HTTP/1.1 200"),
		}
		for _, side := range []string{"guard", "policy"} {
			state, _, rule, tenant, err := r.guardEvent("guard-" + t + "-to-" + t + "-" + side + "-event.json")
			if err == nil && (state != "allowed" || rule == "" || tenant != t) {
				err = fmt.Errorf("%s: %s's %s event: %s by %q for %q", r.dir, t, side, state, rule, tenant)
			}
			checks = append(checks, err)
		}
		if err := errors.Join(checks...); err != nil {
			return err
		}
	}
	return nil
}

// cross: the other tenant's data is dropped by the network (Hubble's drop kept) and, behind a
// probe-scoped opening, refused by the receiver's proxy with a denial line naming both tenants'
// identities; its credentials and policy configuration can be neither read nor changed (the API
// server's 403 kept); its member is refused by the target tenant's guard, decided by that tenant's
// policy with the membership rule, both events carrying the target tenant.
func (r *tenantRecord) cross() error {
	for i, t := range tenants {
		o := tenants[1-i]
		name := "data-" + o + "-to-" + t
		checks := []error{
			r.has(name, o, t, "network", "denied", "dropped"),
			r.holds(name+"-network-flows.txt", o+"/", "<> "+t+"/", "Policy denied DROPPED"),
			r.has(name, o, t, "mesh", "denied", "403-rbac"),
			r.holds(name+"-mesh.http", "HTTP_CODE=403"),
			r.holds(name+"-mesh-receiver-log.txt", `"code":403`, "rbac_access_denied", "/ns/"+o+"/", "/ns/"+t+"/"),
		}
		for _, what := range []string{"credentials", "policy"} {
			checks = append(checks, r.has(what+"-read", o, t, "api", "denied", "403"), r.has(what+"-change", o, t, "api", "denied", "403"))
			for _, verb := range []string{"reads", "changes"} {
				checks = append(checks, r.holds(what+"-"+o+"-"+verb+"-"+t+".json", `"reason": "Forbidden"`, `"code": 403`, `serviceaccount:`+o+`:`, `namespace \"`+t+`\"`))
			}
		}
		checks = append(checks, r.has("guard-cross", o, t, "policy", "denied", "403"),
			r.holds("guard-"+o+"-to-"+t+".http", "HTTP/1.1 403", "POL-RULE-DENY", "m3-tenant-membership"))
		for _, side := range []string{"guard", "policy"} {
			state, code, rule, tenant, err := r.guardEvent("guard-" + o + "-to-" + t + "-" + side + "-event.json")
			if err == nil && (state != "denied" || code != "POL-RULE-DENY" || rule != "m3-tenant-membership" || tenant != t) {
				err = fmt.Errorf("%s: %s's member at %s's %s: %s %s %s for %q", r.dir, o, t, side, state, code, rule, tenant)
			}
			checks = append(checks, err)
		}
		if err := errors.Join(checks...); err != nil {
			return err
		}
	}
	return nil
}

func registerTenantRows(ctx *godog.ScenarioContext, dryRun bool) {
	var r *tenantRecord
	skip := func(f func() error) func() error {
		return func() error {
			if dryRun {
				return godog.ErrSkip
			}
			return f()
		}
	}
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) { r = nil; return c, nil })
	ctx.Step(exact("two organizational tenants represented by separate Kubernetes namespaces"), skip(func() (err error) {
		r, err = readTenantRecord(recordDir("BDD_TENANTS_RECORD"))
		return err
	}))
	ctx.Step(exact("each tenant accesses its own and the other tenant's data, credentials or policy configuration"), skip(func() error {
		// Every case of the record either way, so that nothing below is decided from half a run.
		for i, t := range tenants {
			for _, name := range []string{"data-own", "credentials-own", "credentials-read", "credentials-change", "policy-own", "policy-read", "policy-change", "guard-own", "guard-cross"} {
				from := t
				if strings.HasSuffix(name, "-read") || strings.HasSuffix(name, "-change") || name == "guard-cross" {
					from = tenants[1-i]
				}
				found := false
				for _, c := range r.cases {
					found = found || (c.name == name && c.from == from && c.to == t)
				}
				if !found {
					return fmt.Errorf("%s/cases.tsv: no %s from %s to %s", r.dir, name, from, t)
				}
			}
		}
		return nil
	}))
	ctx.Step(exact("own-tenant access follows authorization policy AND cross-tenant access is denied and evidenced."), skip(func() error {
		return errors.Join(r.own(), r.cross())
	}))
}
