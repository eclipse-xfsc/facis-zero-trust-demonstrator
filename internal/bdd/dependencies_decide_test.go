package bdd

import (
	"testing"
)

const dependencyRecords = "docs/evidences/dependencies-zones-2026-12-03"

func dependenciesDecide(dirs ...string) error {
	var records []*dependencyRecord
	for _, dir := range dirs {
		r, err := readDependencyRecord(dir)
		if err != nil {
			return err
		}
		records = append(records, r)
	}
	return decideDependencies(records)
}

// The TDR-BDD-10 decider accepts the zone records of 3 Dec and refuses a copy with one fact taken out.
func TestDependencyRecordDecider(t *testing.T) {
	a, b := dependencyRecords+"/zone-a", dependencyRecords+"/zone-b"
	if err := dependenciesDecide(repoPath(a), repoPath(b)); err != nil {
		t.Fatal(err)
	}
	if err := dependenciesDecide(repoPath(a)); err == nil {
		t.Error("accepted records without a TCR resolve")
	}
	for name, m := range map[string][4]string{
		"a failed check":             {a, "verdict.txt", "verdict: all checks passed", "verdict: 1 failed"},
		"a dirty tree":               {b, "environment.json", `"dirty": false`, `"dirty": true`},
		"another Keycloak issuer":    {a, "keycloak-discovery.json", `"issuer":"https://keycloak.`, `"issuer":"https://other.`},
		"no signing key":             {b, "keycloak-jwks.json", `"use":"sig"`, `"use":"enc"`},
		"another TSPA DID":           {a, "tspa-did.json", `"id":"did:web:tspa.facis.cloud"`, `"id":"did:web:other"`},
		"a credential not issued by": {a, "tspa-vc.json", `"issuer" : "did:web:tspa.facis.cloud"`, `"issuer" : "did:web:other"`},
		"an empty trust list":        {a, "tspa-trust-list.json", `"TSPName"`, `"Name"`},
		"an unverified credential":   {b, "tcr-resolve.json", `"vcVerified":true`, `"vcVerified":false`},
		"an unverified DID":          {b, "tcr-resolve.json", `"didVerified":true`, `"didVerified":false`},
		"a pointer not resolved":     {b, "tcr-resolve.json", `"dids":["did:web:tspa.facis.cloud"]`, `"dids":[]`},
	} {
		other := b
		if m[0] == b {
			other = a
		}
		if err := dependenciesDecide(mutated(t, m[0], m[1], m[2], m[3]), repoPath(other)); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
