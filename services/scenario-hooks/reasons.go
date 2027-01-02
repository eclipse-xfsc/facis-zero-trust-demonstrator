package main

import (
	"encoding/json"
	"regexp"
)

// sentences are the readable texts a refusal is shown with, by the backend's reason code. The runner
// writes them itself: a backend's own text is never passed on, and an unknown code is shown alone.
var sentences = map[string]string{
	// The verification of the credential (docs/contracts/reason-codes.json).
	"CRED-REVOKED":               "The credential is revoked in the status list.",
	"CRED-INVALID":               "The credential's presentation did not verify.",
	"CRED-ISSUER-UNTRUSTED":      "The credential's issuer is not on the trust list.",
	"CRED-STATUS-UNAVAILABLE":    "The status list could not be read, so the credential is refused.",
	"CRED-OUTCOME-NOT-VERIFIED":  "The verification service did not verify the credential.",
	"CRED-OUTCOME-SIGNATURE":     "The verification outcome's signature is not valid.",
	"CRED-OUTCOME-MISMATCH":      "The verification outcome belongs to another request.",
	"CRED-OUTCOME-EXPIRED":       "The verification outcome is out of its validity period.",
	"CRED-OUTCOME-CONSUMED":      "The verification outcome was already used.",
	"ACQ-OUTCOME-UNAVAILABLE":    "The token store could not get a verification outcome.",
	"ACQ-CHALLENGE-FAILED":       "The Connector gave the token store no challenge.",
	"ACQ-PEER-REFUSED":           "The Connector refused to issue a token.",
	"ACQ-STORE-UNAVAILABLE":      "The token store's database or key store is not available.",
	"TOKEN_SESSION_NOT_READY":    "The Participant has no token yet.",
	"TOKEN_AUTHORIZE_FAILED":     "The Participant could not authorise the request with its token.",
	"TOKEN_REJECTED":             "The token or its proof was rejected.",
	"TOKEN_FORBIDDEN":            "The policy does not allow this request for the token's scopes.",
	"TOKEN_RESOURCE_UNAVAILABLE": "The Protected Resource or its guard is not available.",
	"TOKEN_RESOURCE_INVALID":     "The Protected Resource's answer was not valid and was discarded.",
	"SAMPLE_REQUEST_TIMEOUT":     "The Protected Resource did not answer in time.",
	"SAMPLE_CONNECTION_FAILURE":  "The Protected Resource could not be reached.",
	"STATUS-LIST-UNINITIALISED":  "The status list has not been created yet.",
	"reset_wait_timeout":         "The Participant did not stop its current work in time.",
	"SEED-CALLER-DENIED":         "This identity may not rotate the credential.",
	"SEED-ROTATION-FAILED":       "The new credential could not be issued or stored.",
}

var reasonPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// reasonOf is the reason code in a backend's refusal, or "" when it has none of a code's form.
func reasonOf(body []byte) string {
	var in struct {
		Code       string `json:"code"`
		ReasonCode string `json:"reasonCode"`
		Reason     string `json:"reason"`
		Error      string `json:"error"` // the status list's
	}
	_ = json.Unmarshal(body, &in)
	for _, c := range []string{in.Code, in.ReasonCode, in.Reason, in.Error} {
		if reasonPattern.MatchString(c) {
			return c
		}
	}
	return ""
}
