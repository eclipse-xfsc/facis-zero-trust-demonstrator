package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
)

// revocation is the seeded material the revoke and reset steps act on, fixed by configuration: one
// profile, one credential, one status-list entry, one token-store route. Nothing in a request can
// name another. Without it the steps that need it answer 503, as before they were deployed.
type revocation struct {
	profile       string        // the one profile a revoke may name (participant-reader)
	statusBase    string        // the status-list service, e.g. http://status-list.ztd-mgmt.svc.cluster.local:8080
	listName      string        // the list the seeded credential's status names
	listIndex     int           // its index
	issuer        string        // the credential's issuer: the list's iss
	issuerKeys    if03.Issuers  // that issuer's keys, which sign the list
	verifier      outcomeSource // presents the seeded credential to the verification service
	outcomeKeys   if03.Issuers  // the verification service's outcome key
	probeAudience string        // audience of the probe's fresh challenge (an absolute URL)
	tokenStore    string        // the token store's API, e.g. http://ztd-token-store.ztd-data.svc.cluster.local:8080
	route         string        // the seeded profile's token-store route
	newChallenge  func() string // a fresh challenge per probe
	now           func() time.Time
	credential    string // the holder's credential file: the seeded credential the probe presents
}

// seededRef reads the credential the probe will present and returns its reference, refusing one that
// is not the seeded credential this runner is configured for: another issuer, or another status entry.
func (r *revocation) seededRef() (string, error) {
	raw, err := os.ReadFile(r.credential)
	if err != nil {
		return "", errors.New("the holder's credential cannot be read")
	}
	return r.refOf(raw)
}

func (r *revocation) refOf(raw []byte) (string, error) {
	held, err := sdjwt.Inspect(strings.TrimSpace(string(raw)), r.now())
	if err != nil {
		return "", errors.New("the holder's credential is not a usable SD-JWT VC")
	}
	if held.Issuer != r.issuer || held.Status == nil || held.Status.URI != r.statusURI() || held.Status.Index != r.listIndex {
		return "", errors.New("the holder's credential is not the seeded one (issuer or status entry differs)")
	}
	id := held.JTI
	if id == "" {
		id = held.VCT
	}
	return if03.CredentialRef(held.Issuer, id), nil
}

type outcomeSource interface {
	Outcome(ctx context.Context, ch connectorclient.Challenge) (string, error)
}

// statusURI is the canonical URI of the list: the one the credential names and the verifier fetches.
func (r *revocation) statusURI() string {
	return r.statusBase + "/lists/" + r.listName + ".jwt"
}

// publishStatus sets the seeded entry to 0 or 1 and returns the value the service acknowledged after
// its write.
func (s steps) publishStatus(ctx context.Context, value json.RawMessage) (any, *stepError) {
	r := s.revocation
	var p *int
	if err := json.Unmarshal(value, &p); err != nil || p == nil || (*p != 0 && *p != 1) {
		return nil, fail(http.StatusBadRequest, codeInvalid, "value must be 0 or 1")
	}
	v := *p
	url := fmt.Sprintf("%s/lists/%s/entries/%d", r.statusBase, r.listName, r.listIndex)
	var out struct {
		Index int `json:"index"`
		Value int `json:"value"`
	}
	if e := s.send(ctx, http.MethodPut, url, "text/plain", []byte(fmt.Sprint(v)), &out); e != nil {
		return nil, e
	}
	if out.Index != r.listIndex || out.Value != v {
		return nil, fail(http.StatusBadGateway, codeFailed, "status list acknowledged index %d value %d, not %d/%d", out.Index, out.Value, r.listIndex, v)
	}
	return v, nil
}

// readStatus reads the seeded entry back from the list the verifier reads, checked as the verifier
// checks it (issuer, kid, signature, sub, expiry), and returns 0 or 1.
func (s steps) readStatus(ctx context.Context) (any, *stepError) {
	r := s.revocation
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.statusURI(), nil)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, codeFailed, "request: %v", err)
	}
	req.Header.Set("Accept", "application/statuslist+jwt")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeUnreachable, "GET %s: unreachable", r.statusURI())
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, refused(http.MethodGet, r.statusURI(), resp.StatusCode, body)
	}
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeUnreachable, "GET %s: reading the answer failed", r.statusURI())
	}
	list, err := statuslist.Parse(strings.TrimSpace(string(body)), r.issuerKeys, r.issuer, r.statusURI(), r.now())
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeFailed, "the status list does not verify: %v", err)
	}
	st, err := list.At(r.listIndex)
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeFailed, "index %d: %v", r.listIndex, err)
	}
	if st == statuslist.Valid {
		return 0, nil
	}
	return 1, nil
}

// retireToken retires the seeded route's live upstream token in the token store. Only the seeded
// profile is accepted.
func (s steps) retireToken(ctx context.Context, value json.RawMessage, c call) (any, *stepError) {
	r := s.revocation
	var profile string
	if err := json.Unmarshal(value, &profile); err != nil || profile != r.profile {
		return nil, fail(http.StatusBadRequest, codeInvalid, "value must be the seeded profile %q", r.profile)
	}
	body, _ := json.Marshal(map[string]string{"route": r.route, "actor": c.operator, "scenarioId": c.scenarioID, "requestId": c.requestID})
	var out struct {
		Route   string   `json:"route"`
		Retired []string `json:"retired"`
	}
	if e := s.send(ctx, http.MethodPost, r.tokenStore+"/internal/retire", "application/json", body, &out); e != nil {
		return nil, e
	}
	if out.Route != r.route {
		return nil, fail(http.StatusBadGateway, codeFailed, "token store retired route %q, not %q", out.Route, r.route)
	}
	return true, nil
}

// acquireRoute runs the explicit acquisition of the seeded route and returns its outcome: activated,
// or refused with the code, the verifier's cause and its sentence. A refusal is the expected answer after a revoke,
// so it is a value, not a step failure; ORCE checks it.
func (s steps) acquireRoute(ctx context.Context, c call) (any, *stepError) {
	r := s.revocation
	body, _ := json.Marshal(map[string]string{"route": r.route, "actor": c.operator, "scenarioId": c.scenarioID, "requestId": c.requestID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.tokenStore+"/internal/acquire", bytes.NewReader(body))
	if err != nil {
		return nil, fail(http.StatusInternalServerError, codeFailed, "request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeUnreachable, "POST %s/internal/acquire: unreachable", r.tokenStore)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		Route   string `json:"route"`
		Outcome string `json:"outcome"`
		Code    string `json:"code"`
		Cause   string `json:"cause"`
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		return nil, refused(http.MethodPost, r.tokenStore+"/internal/acquire", resp.StatusCode, raw)
	}
	if json.Unmarshal(raw, &out) != nil ||
		out.Route != r.route || (out.Outcome != "activated" && out.Outcome != "refused") {
		return nil, fail(http.StatusBadGateway, codeFailed, "token store acquisition answered %d", resp.StatusCode)
	}
	v := map[string]string{"outcome": out.Outcome}
	if out.Outcome == "refused" {
		v["code"], v["cause"] = out.Code, out.Cause
		if text := sentences[cmp.Or(out.Cause, out.Code)]; text != "" {
			v["message"] = text
		}
	}
	return v, nil
}

// verifyRevocation presents the seeded credential to the verification service under a fresh
// challenge and checks the signed outcome against the service's key. It returns "revoked" only for a
// correctly signed, current, bound outcome that is not verified with cause CRED-REVOKED; "verified"
// for a verified one; anything else fails the step. The probe consumes its own request only: it
// touches no token-store state.
func (s steps) verifyRevocation(ctx context.Context) (any, *stepError) {
	r := s.revocation
	ref, err := r.seededRef()
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeFailed, "%v", err)
	}
	now := r.now()
	ch := connectorclient.Challenge{Value: r.newChallenge(), ClientID: "scenario-hooks-probe",
		Audience: r.probeAudience, ExpiresAt: now.Add(60 * time.Second)}
	compact, err := r.verifier.Outcome(ctx, ch)
	if err != nil {
		return nil, fail(http.StatusBadGateway, codeFailed, "verification service: %s", verificationclient.Stage(err))
	}
	_, err = if03.Verify(compact, r.outcomeKeys, if03.Expect{ClientID: ch.ClientID, Challenge: ch.Value, Audience: ch.Audience}, r.now())
	var ifErr *if03.Error
	var answer string
	switch {
	case err == nil:
		answer = "verified"
	case errors.As(err, &ifErr) && ifErr.Code == if03.CodeNotVerified && ifErr.Cause == if03.CodeRevoked:
		answer = "revoked"
	case errors.As(err, &ifErr):
		e := fail(http.StatusBadGateway, codeFailed, "outcome refused: %s %s", ifErr.Code, ifErr.Cause)
		e.reason = cmp.Or(ifErr.Cause, ifErr.Code)
		return nil, e
	default:
		return nil, fail(http.StatusBadGateway, codeFailed, "outcome refused")
	}
	// Verify has checked this outcome's signature, so its credential_refs are the signer's: the
	// outcome must be about the seeded credential, not merely some revoked one.
	if !slices.Contains(if03.UnverifiedCredentialRefs(compact), ref) {
		return nil, fail(http.StatusBadGateway, codeFailed, "the outcome does not name the seeded credential")
	}
	return answer, nil
}

// send posts a body and decodes a 200 JSON answer, mapping failures as call does.
func (s steps) send(ctx context.Context, method, url, contentType string, body []byte, out any) *stepError {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return fail(http.StatusInternalServerError, codeFailed, "request: %v", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return fail(http.StatusBadGateway, codeUnreachable, "%s %s: unreachable", method, url)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return fail(http.StatusBadGateway, codeUnreachable, "%s %s: reading the answer failed", method, url)
	}
	if resp.StatusCode != http.StatusOK {
		return refused(method, url, resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fail(http.StatusBadGateway, codeFailed, "%s %s: malformed answer", method, url)
	}
	return nil
}

func randomChallenge() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
