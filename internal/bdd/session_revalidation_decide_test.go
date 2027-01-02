package bdd

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// sessionRecordFile is the session record of the ZT-47 run kept in the repository.
const sessionRecordFile = "docs/evidences/bdd-quality-rows-2026-12-07/zt-47/session-revalidation.json"

// The ZT-47 decider accepts the committed session record and refuses a copy of it with any one of
// the facts the row rests on changed.
func TestSessionRecordDecider(t *testing.T) {
	raw, err := os.ReadFile(repoPath(sessionRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := decideSessionRecord(raw); err != nil {
		t.Fatal(err)
	}

	list := func(r map[string]any, key string) []any { return r[key].([]any) }
	item := func(r map[string]any, key string, i int) map[string]any {
		l := list(r, key)
		if i < 0 {
			i += len(l)
		}
		return l[i].(map[string]any)
	}
	// shift moves a recorded time.
	shift := func(m map[string]any, key string, d time.Duration) {
		at, err := time.Parse(time.RFC3339Nano, m[key].(string))
		if err != nil {
			t.Fatal(err)
		}
		m[key] = at.Add(d).Format(time.RFC3339Nano)
	}
	for name, change := range map[string]func(r map[string]any){
		"an interval above 15 minutes": func(r map[string]any) { r["interval_seconds"] = 901.0 },
		"no interval":                  func(r map[string]any) { r["interval_seconds"] = 0.0 },
		"no request served":            func(r map[string]any) { r["served_while_verified"] = 0.0 },
		"two tokens for the session":   func(r map[string]any) { r["tokens"] = list(r, "tokens")[:2] },
		"a token that outlives the interval": func(r map[string]any) {
			shift(item(r, "tokens", 1), "expires_at", time.Second)
		},
		"a token granted on the verification of the one before": func(r map[string]any) {
			tokens := list(r, "tokens")
			tokens[2] = tokens[1]
		},
		"a verification after the token before expired": func(r map[string]any) {
			for i := 2; i < len(list(r, "tokens")); i++ {
				for _, key := range []string{"verified_at", "issued_at", "expires_at"} {
					shift(item(r, "tokens", i), key, 4*time.Second)
				}
			}
		},
		"no renewal with the revoked outcome": func(r map[string]any) { r["revoked_renewals"] = []any{} },
		"a token granted on a revoked outcome": func(r map[string]any) {
			renewal := item(r, "revoked_renewals", 0)
			renewal["status"], renewal["reason"], renewal["token_issued"] = 200.0, "", true
		},
		"a revoked outcome refused for another reason": func(r map[string]any) { item(r, "revoked_renewals", 0)["reason"] = "invalid_client" },
		"a verification after the revocation": func(r map[string]any) {
			r["revoked_at"] = r["last_verified_at"]
			shift(r, "revoked_at", -time.Second)
		},
		"access ending later than one interval": func(r map[string]any) { shift(r, "access_ends_at", time.Second) },
		"a request served after access ended":   func(r map[string]any) { item(r, "after_revocation", -1)["status"] = 200.0 },
		"data returned after access ended":      func(r map[string]any) { item(r, "after_revocation", -1)["data"] = true },
		"two requests after access ended": func(r map[string]any) {
			after := list(r, "after_revocation")
			r["after_revocation"] = after[:len(after)-1]
		},
		"a verifier that is not the verification service": func(r map[string]any) { r["verifier"].(map[string]any)["service"] = "fixture signer" },
		"no verifier named":                         func(r map[string]any) { delete(r, "verifier") },
		"no outcome key named":                      func(r map[string]any) { r["verifier"].(map[string]any)["kid"] = "" },
		"a revoked credential answered verified":    func(r map[string]any) { r["verifier"].(map[string]any)["revoked_status"] = "verified" },
		"a revocation signed with another reason":   func(r map[string]any) { r["verifier"].(map[string]any)["revoked_reason"] = "CRED-INVALID" },
		"an expired token served":                   func(r map[string]any) { r["direct_token"].(map[string]any)["status_after_expiry"] = 200.0 },
		"an expired token refused for another fact": func(r map[string]any) { r["direct_token"].(map[string]any)["reason_after_expiry"] = "token_invalid" },
		"a token refused before its expiry":         func(r map[string]any) { r["direct_token"].(map[string]any)["status_before_expiry"] = 401.0 },
	} {
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		change(record)
		changed, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := decideSessionRecord(changed); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if err := decideSessionRecord([]byte("{")); err == nil {
		t.Error("accepted a record that is not JSON")
	}
}
