package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cucumber/godog"
)

// TDR-BDD-10 (External dependency reachability) in the cluster mode, decided from the records of
// scripts/verify-dependencies/verify.sh run inside the zones, named by
//
//	BDD_DEPENDENCIES_RECORDS  the runs' directories, comma-separated (one per zone)
//
// Each record must have passed on a clean tree and show, from inside its zone: the Keycloak realm's
// OIDC discovery document with the configured issuer and a JWKS with a signing key; the TSPA's DID
// document, trust-list credential and trust list read directly, or, on the zone that hosts the TSPA
// (whose ingress admits its TCR and outside callers only), the same read by the zone's TCR. At least
// one record must show the TCR answering a resolve with the DID and the credential verified.
// In the cluster dry run every step is skipped.

type dependencyRecord struct {
	dir string
	env struct {
		Dirty          bool   `json:"dirty"`
		Failures       int    `json:"failures"`
		KeycloakIssuer string `json:"keycloakIssuer"`
		TSPADid        string `json:"tspaDid"`
		TrustDomain    string `json:"trustDomain"`
	}
	hostsTSPA, hasTCR bool
}

func readDependencyRecord(dir string) (*dependencyRecord, error) {
	r := &dependencyRecord{dir: dir}
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	if len(verdict) == 0 || verdict[len(verdict)-1] != "verdict: all checks passed" {
		return nil, fmt.Errorf("%s: the dependency probe did not pass", dir)
	}
	for _, line := range verdict {
		if strings.Contains(line, "FAIL") {
			return nil, fmt.Errorf("%s: %s", dir, line)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &r.env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if r.env.Dirty || r.env.Failures != 0 || r.env.KeycloakIssuer == "" || r.env.TSPADid == "" {
		return nil, fmt.Errorf("%s/environment.json: dirty %v, failures %d, issuer %q, TSPA %q", dir, r.env.Dirty, r.env.Failures, r.env.KeycloakIssuer, r.env.TSPADid)
	}
	evidence, err := os.ReadFile(filepath.Join(dir, "evidence.md"))
	if err != nil {
		return nil, err
	}
	r.hostsTSPA = strings.Contains(string(evidence), "recorded, not counted (this zone hosts the TSPA")
	_, err = os.Stat(filepath.Join(dir, "tcr-resolve.json"))
	r.hasTCR = err == nil
	return r, nil
}

// doc reads one answer the record kept.
func (r *dependencyRecord) doc(name string, v any) error {
	raw, err := os.ReadFile(filepath.Join(r.dir, name+".json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s/%s.json: %w", r.dir, name, err)
	}
	return nil
}

// keycloak: the discovery document names the configured realm as its issuer and its endpoints under
// it, and the JWKS it names holds a signing key.
func (r *dependencyRecord) keycloak() error {
	var d struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JwksURI               string `json:"jwks_uri"`
	}
	if err := r.doc("keycloak-discovery", &d); err != nil {
		return err
	}
	i := r.env.KeycloakIssuer
	if d.Issuer != i || !strings.HasPrefix(d.AuthorizationEndpoint, i+"/") || !strings.HasPrefix(d.TokenEndpoint, i+"/") || !strings.HasPrefix(d.JwksURI, i+"/") {
		return fmt.Errorf("%s: Keycloak discovery: issuer %q, endpoints %q %q %q; want under %q", r.dir, d.Issuer, d.AuthorizationEndpoint, d.TokenEndpoint, d.JwksURI, i)
	}
	type key struct{ Kid, Use string }
	var jwks struct {
		Keys []key `json:"keys"`
	}
	if err := r.doc("keycloak-jwks", &jwks); err != nil {
		return err
	}
	if !slices.ContainsFunc(jwks.Keys, func(k key) bool { return k.Use == "sig" && k.Kid != "" }) {
		return fmt.Errorf("%s: the Keycloak JWKS holds no signing key", r.dir)
	}
	return nil
}

// tspaDirect: the DID document of the TSPA, the trust-list credential it names, issued by it, and the
// trust list the credential names, with at least one provider entry.
func (r *dependencyRecord) tspaDirect() error {
	type service struct {
		Type string `json:"type"`
	}
	var did struct {
		ID      string    `json:"id"`
		Service []service `json:"service"`
	}
	if err := r.doc("tspa-did", &did); err != nil {
		return err
	}
	if did.ID != r.env.TSPADid || !slices.Contains(did.Service, service{"gx-trust-list-issuer"}) {
		return fmt.Errorf("%s: TSPA DID document %q without a gx-trust-list-issuer service", r.dir, did.ID)
	}
	var vc struct {
		Issuer string `json:"issuer"`
		Proof  struct {
			VerificationMethod string `json:"verificationMethod"`
		} `json:"proof"`
		CredentialSubject struct {
			TrustlistURI string `json:"trustlistURI"`
		} `json:"credentialSubject"`
	}
	if err := r.doc("tspa-vc", &vc); err != nil {
		return err
	}
	if vc.Issuer != r.env.TSPADid || !strings.HasPrefix(vc.Proof.VerificationMethod, r.env.TSPADid+"#") || vc.CredentialSubject.TrustlistURI == "" {
		return fmt.Errorf("%s: trust-list credential issued by %q, proof %q, list %q", r.dir, vc.Issuer, vc.Proof.VerificationMethod, vc.CredentialSubject.TrustlistURI)
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "tspa-trust-list.json"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(raw), `"TSPName"`) {
		return fmt.Errorf("%s: the trust list holds no provider entry", r.dir)
	}
	return nil
}

// tcr: the zone's TCR resolved the zone's pointer in DNS to the TSPA's DID, verified the DID document
// and the trust-list credential, and returned the trust list.
func (r *dependencyRecord) tcr() error {
	var res struct {
		TrustSchemePointers []struct {
			Pointer string   `json:"pointer"`
			DIDs    []string `json:"dids"`
			Error   any      `json:"error"`
		} `json:"trustSchemePointers"`
		ResolvedResults []struct {
			DID         string `json:"did"`
			ResolvedDoc struct {
				DIDVerified bool `json:"didVerified"`
				Endpoints   []struct {
					VCVerified bool            `json:"vcVerified"`
					TrustList  json.RawMessage `json:"trustList"`
				} `json:"endpoints"`
			} `json:"resolvedDoc"`
		} `json:"resolvedResults"`
	}
	if err := r.doc("tcr-resolve", &res); err != nil {
		return err
	}
	pointer := false
	for _, p := range res.TrustSchemePointers {
		pointer = pointer || (p.Pointer == r.env.TrustDomain && p.Error == nil && slices.Contains(p.DIDs, r.env.TSPADid))
	}
	if !pointer {
		return fmt.Errorf("%s: the TCR did not resolve %q to %q", r.dir, r.env.TrustDomain, r.env.TSPADid)
	}
	for _, res := range res.ResolvedResults {
		if res.DID != r.env.TSPADid || !res.ResolvedDoc.DIDVerified {
			continue
		}
		for _, e := range res.ResolvedDoc.Endpoints {
			if e.VCVerified && strings.Contains(string(e.TrustList), `"TSPName"`) {
				return nil
			}
		}
	}
	return fmt.Errorf("%s: the TCR returned no verified DID with a verified trust-list credential and its list", r.dir)
}

func (r *dependencyRecord) decide() error {
	checks := []error{r.keycloak()}
	if r.hostsTSPA {
		// The probe pod of the hosting zone is dropped by the TSPA's ingress by design; the zone's TCR
		// is the reader there.
		if !r.hasTCR {
			return fmt.Errorf("%s: the zone hosts the TSPA and the record has no TCR read of it", r.dir)
		}
	} else {
		checks = append(checks, r.tspaDirect())
	}
	if r.hasTCR {
		checks = append(checks, r.tcr())
	}
	return errors.Join(checks...)
}

func readDependencyRecords(list string) ([]*dependencyRecord, error) {
	if list == "" {
		return nil, errors.New("the row needs BDD_DEPENDENCIES_RECORDS, the run directories of scripts/verify-dependencies/verify.sh")
	}
	var records []*dependencyRecord
	for _, dir := range strings.Split(list, ",") {
		if dir = strings.TrimSpace(dir); !filepath.IsAbs(dir) {
			dir = repoPath(dir)
		}
		r, err := readDependencyRecord(dir)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}

func decideDependencies(records []*dependencyRecord) error {
	var checks []error
	tcr := false
	for _, r := range records {
		checks = append(checks, r.decide())
		tcr = tcr || r.hasTCR
	}
	if !tcr {
		checks = append(checks, errors.New("no record shows a TCR resolve"))
	}
	return errors.Join(checks...)
}

func registerDependencyRows(ctx *godog.ScenarioContext, dryRun bool) {
	var records []*dependencyRecord
	skip := func(f func() error) func() error {
		return func() error {
			if dryRun {
				return godog.ErrSkip
			}
			return f()
		}
	}
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) { records = nil; return c, nil })
	ctx.Step(exact("the target deployment"), skip(func() (err error) {
		records, err = readDependencyRecords(os.Getenv("BDD_DEPENDENCIES_RECORDS"))
		return err
	}))
	ctx.Step(exact("dependency health/connectivity checks are executed"), skip(func() error {
		for _, r := range records {
			if _, err := os.Stat(filepath.Join(r.dir, "keycloak-discovery.json")); err != nil {
				return fmt.Errorf("%s: no Keycloak probe: %w", r.dir, err)
			}
		}
		return nil
	}))
	ctx.Step(exact("the required Keycloak and trust endpoints are reachable and their expected interfaces respond."), skip(func() error {
		return decideDependencies(records)
	}))
}
