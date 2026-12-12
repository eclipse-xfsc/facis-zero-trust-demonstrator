package bdd

import (
	"errors"
	"testing"
)

func tenantsDecide(dir string) error {
	r, err := readTenantRecord(dir)
	if err != nil {
		return err
	}
	return errors.Join(r.own(), r.cross())
}

// The ZT-53 decider accepts the kind record with the tenant guards, refuses zone A's (no guards), and
// refuses a copy of the kind record with one fact taken out.
func TestTenantRecordDecider(t *testing.T) {
	const kind = "docs/evidences/tenants-kind-2026-11-22"
	if err := tenantsDecide(repoPath(kind)); err != nil {
		t.Fatal(err)
	}
	if err := tenantsDecide(repoPath("docs/evidences/tenants-zone-a-2026-11-22/proof")); err == nil {
		t.Error("accepted a record without the tenant guards")
	}
	for name, m := range map[string][3]string{
		"a failed check":             {"verdict.txt", "PASS  cleanup", "FAIL  cleanup"},
		"cross-tenant data served":   {"cases.tsv", "data-tenant-b-to-tenant-a\ttenant-b\ttenant-a\tnetwork\tdenied\tdropped", "data-tenant-b-to-tenant-a\ttenant-b\ttenant-a\tnetwork\tdenied\t200"},
		"no Hubble drop kept":        {"data-tenant-a-to-tenant-b-network-flows.txt", "Policy denied DROPPED", "FORWARDED"},
		"no denial line":             {"data-tenant-b-to-tenant-a-mesh-receiver-log.txt", "rbac_access_denied", "allowed"},
		"credentials read":           {"credentials-tenant-a-reads-tenant-b.json", `"code": 403`, `"code": 200`},
		"policy changed":             {"policy-tenant-b-changes-tenant-a.json", `"reason": "Forbidden"`, `"reason": "OK"`},
		"guard allowed the outsider": {"guard-tenant-a-to-tenant-b-guard-event.json", `"state":"denied"`, `"state":"allowed"`},
		"policy of another tenant":   {"guard-tenant-b-to-tenant-a-policy-event.json", `"tenant":"tenant-a"`, `"tenant":"tenant-b"`},
		"own access refused":         {"data-own-tenant-b.http", "HTTP_CODE=200", "HTTP_CODE=403"},
	} {
		if err := tenantsDecide(mutated(t, kind, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
