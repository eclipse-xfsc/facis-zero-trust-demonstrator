package gatekeeperload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

var coords = tsabundle.Coordinates{Repository: "policies", Group: "facis", Name: "admission", Version: "1.0"}

const policyDir = "../../policies/tsa/facis/admission/1.0/"

func TestRegoMovesTheBundlesDataIntoTheModule(t *testing.T) {
	for name, c := range map[string]struct{ policy, want, refusal string }{
		"both documents":     {"a := data.bundle.revision\nb := data.config.x", "a := tsa_data.bundle.revision\nb := tsa_data.config.x", ""},
		"a field named data": {"a := input.review.object.data.config", "a := input.review.object.data.config", ""},
		"after a line break": {"a := input.review.object.\n data.config", "a := input.review.object.\n data.config", ""},
		"comments":           {"# data.other, and a \" quote\na := 1", "# data.other, and a \" quote\na := 1", ""},
		"strings":            {"a := \"data.other \\\" data\" b := `data.other`", "a := \"data.other \\\" data\" b := `data.other`", ""},
		"a longer name":      {"my_data.x == data_x", "my_data.x == data_x", ""},
		"another document":   {"a := data.inventory", "", "other than"},
		"the whole":          {"a := data", "", "other than"},
		"by a key":           {`a := data["config"]`, "", "other than"},
		"a longer member":    {"a := data.configuration", "", "other than"},
		"an import":          {"import data.config", "", "other than"},
		"a mock":             {"a := b with data.config as 1", "", "other than"},
		"the loader's name":  {"tsa_data := 1", "", "the loader's"},
		"an open string":     {`a := "data.config`, "", "does not end"},
	} {
		got, err := Rego(c.policy, json.RawMessage(`{"config":{"x":true}}`))
		switch {
		case c.refusal != "":
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: %v, want a refusal with %q", name, err, c.refusal)
			}
		case err != nil || got != c.want+"\n\n# The bundle's data.\ntsa_data := {\"config\":{\"x\":true}}\n":
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, data := range []string{"", "[]", "{", "null"} {
		if _, err := Rego("a := 1", json.RawMessage(data)); err == nil {
			t.Errorf("data %q accepted", data)
		}
	}
}

// cluster is the Kubernetes API with Gatekeeper behind it. An apply leaves the fields it does not name,
// a JSON patch replaces the spec, and the server adds a default to a template. An object gets a new
// generation when its spec changed, and Gatekeeper's webhook pods report it after the next read,
// refusing a template whose Rego holds "refuse me".
type cluster struct {
	mu      sync.Mutex
	objects map[string]object
	writes  int
	pods    int
	slow    bool // Gatekeeper reports nothing new
	// broken: Gatekeeper reports an error on every template that is not the loader's block
	broken bool
	down   bool // the API answers 500
	// broke is the one path the API answers 500 for.
	broke  string
	noKind int // so many requests come before the API server knows the constraint's kind
	// silent is the revision whose template in force Gatekeeper never reports on; it takes it as a candidate.
	silent string
	// seen is every revision the template in force was written as, in order and without repeats.
	seen []string
	// reads is how many requests other than the loader's writes came.
	reads int
}

const (
	templatePath   = "/apis/templates.gatekeeper.sh/v1/constrainttemplates/tsafacisadmission"
	constraintPath = "/apis/constraints.gatekeeper.sh/v1beta1/tsafacisadmission/tsa-facis-admission"
)

func merge(into, from object) object {
	out := object{}
	for k, v := range into {
		out[k] = v
	}
	for k, v := range from {
		a, _ := out[k].(object)
		b, ok := v.(object)
		if ok && a != nil {
			v = merge(a, b)
		}
		out[k] = v
	}
	return out
}

func (c *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serve(w, r)
	if rev := revision(c.objects[templatePath]); rev != "" && (len(c.seen) == 0 || c.seen[len(c.seen)-1] != rev) {
		c.seen = append(c.seen, rev)
	}
}

func (c *cluster) serve(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"message":"`+message+`"}`)
	}
	constraint := strings.HasPrefix(r.URL.Path, "/apis/constraints.gatekeeper.sh/")
	now := c.objects[r.URL.Path]
	switch kind := r.Header.Get("Content-Type"); {
	case c.down || r.URL.Path == c.broke:
		refuse(http.StatusInternalServerError, "etcd")
		return
	case r.Header.Get("Authorization") != "Bearer token":
		refuse(http.StatusUnauthorized, "Unauthorized")
		return
	case r.Method != http.MethodPatch || r.URL.Query().Get("fieldManager") != "tsa-policy-loader":
		c.reads++
		refuse(http.StatusBadRequest, "not a write of the loader")
		return
	case constraint && (c.objects[templatePath] == nil || c.noKind > 0):
		// Of a kind it does not know the API server answers in plain text.
		c.noKind--
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	case now == nil && kind != "application/apply-patch+yaml":
		refuse(http.StatusNotFound, "not found")
		return
	case kind == "application/apply-patch+yaml" && r.URL.Query().Get("force") == "true":
		var o object
		_ = json.NewDecoder(r.Body).Decode(&o)
		if now == nil {
			now = object{"metadata": object{"uid": "uid", "generation": 0.0}}
		}
		merged := merge(now, o)
		annotations, _ := merged["metadata"].(object)["annotations"].(object)
		size := 0
		for k, v := range annotations {
			size += len(k) + len(v.(string))
		}
		if size > 256<<10 {
			refuse(http.StatusUnprocessableEntity, "metadata.annotations: Too long: may not be more than 262144 bytes")
			return
		}
		c.store(r.URL.Path, merged, constraint)
	case kind == "application/json-patch+json":
		var ops []struct {
			Op, Path string
			Value    object
		}
		if json.NewDecoder(r.Body).Decode(&ops) != nil || len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != "/spec" {
			refuse(http.StatusBadRequest, "another patch")
			return
		}
		o := merge(now, object{})
		o["spec"] = ops[0].Value
		c.store(r.URL.Path, o, constraint)
	default:
		refuse(http.StatusBadRequest, "another write")
		return
	}
	answer := c.objects[r.URL.Path]
	_ = json.NewEncoder(w).Encode(answer)
	if c.silent == "" || r.URL.Path != templatePath || revision(answer) != c.silent {
		c.report(answer, constraint)
	}
}

func (c *cluster) store(path string, o object, constraint bool) {
	if !constraint {
		o["spec"] = merge(o["spec"].(object), object{"crd": object{"spec": object{"validation": object{"legacySchema": false}}}})
	}
	if now := c.objects[path]; now == nil || !reflect.DeepEqual(now["spec"], o["spec"]) {
		meta := merge(o["metadata"].(object), object{})
		meta["generation"] = meta["generation"].(float64) + 1
		o["metadata"] = meta
	}
	c.objects[path] = o
	c.writes++
}

func (c *cluster) report(o object, constraint bool) {
	if c.slow {
		return
	}
	generation := o["metadata"].(object)["generation"]
	spec, _ := json.Marshal(o["spec"])
	pods := []any{object{"observedGeneration": generation, "operations": []any{"audit"}, "templateUID": "uid"}}
	for range c.pods {
		pod := object{"observedGeneration": generation, "operations": []any{"webhook"}}
		if constraint {
			pod["constraintUID"], pod["enforced"] = "uid", true
		} else {
			pod["templateUID"] = "uid"
		}
		if strings.Contains(string(spec), "refuse me") || (c.broken && !constraint && !strings.Contains(string(spec), BlockedCode)) {
			pod["errors"] = []any{object{"code": "ingest_error", "message": "rego_type_error"}}
		}
		pods = append(pods, pod)
	}
	o["status"] = object{"byPod": pods}
}

func (c *cluster) object(path string) object {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects[path]
}

func (c *cluster) template() object { return c.object(templatePath) }

// change gives the cluster other faults, between two passes of the loader.
func (c *cluster) change(faults func(*cluster)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	faults(c)
}

// byHand changes an object's spec as somebody beside the loader would.
func (c *cluster) byHand(path string, spec object) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := merge(c.objects[path], object{"spec": spec})
	c.store(path, o, path == constraintPath)
}

func revision(template object) string {
	meta, _ := template["metadata"].(object)
	annotations, _ := meta["annotations"].(object)
	rev, _ := annotations[RevisionAnnotation].(string)
	return rev
}

const (
	wantedMatch      = `"match":{"namespaceSelector":{"matchLabels":{"a":"b"}}}`
	wantedConstraint = `{"enforcementAction":"deny",` + wantedMatch + `}`
)

// configured is a rig whose constraint has another action than deny, and that constraint as the cluster holds it.
func configured(t *testing.T, action string) (*rig, any) {
	t.Helper()
	r := newRig(t)
	r.Constraint = json.RawMessage(`{"enforcementAction":"` + action + `",` + wantedMatch + `}`)
	var spec any
	_ = json.Unmarshal(r.Constraint, &spec)
	return r, spec
}

// held gives, each time it is called, what the cluster held in turn since the call before, after every request
// the loader sent to the Kubernetes API: the revision of the template in force with the constraint's action.
func (r *rig) held(t *testing.T) func() []string {
	t.Helper()
	var states []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.c.ServeHTTP(w, q)
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		state := revision(r.c.objects[templatePath]) + " with "
		if constraint := r.c.objects[constraintPath]; constraint == nil {
			state += "no constraint"
		} else {
			state += fmt.Sprint(constraint["spec"].(object)["enforcementAction"])
		}
		if len(states) == 0 || states[len(states)-1] != state {
			states = append(states, state)
		}
	}))
	t.Cleanup(api.Close)
	r.API = &API{Base: api.URL, HTTP: api.Client(), Token: r.API.Token}
	return func() []string {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		since := states
		states = nil
		return since
	}
}

type rig struct {
	*Loader
	c      *cluster
	source *tsabundle.Source // what the TSA pod answers; nil: 503
	hang   chan struct{}     // not nil: the TSA pod answers nothing until it is closed
	asked  atomic.Int32      // the requests the TSA pod got
}

func newRig(t *testing.T) *rig {
	t.Helper()
	LoadWindow, pause = 300*time.Millisecond, time.Millisecond
	r := &rig{c: &cluster{objects: map[string]object{}, pods: 2}}
	tsa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.asked.Add(1)
		if r.hang != nil {
			<-r.hang
		}
		if r.source == nil || q.URL.Path != coords.SourcePath() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(r.source)
	}))
	api := httptest.NewServer(r.c)
	t.Cleanup(tsa.Close)
	t.Cleanup(api.Close)
	r.Loader = &Loader{Source: tsa.URL + coords.SourcePath(), HTTP: tsa.Client(), Webhooks: 2, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		API:        &API{Base: api.URL, HTTP: api.Client(), Token: func() (string, error) { return "token\n", nil }},
		Constraint: json.RawMessage(wantedConstraint)}
	return r
}

// policy is the committed policy as the TSA would hold it under a revision, with extra Rego.
func policy(t *testing.T, revision, extra string) *tsabundle.Source {
	t.Helper()
	rego, err := os.ReadFile(policyDir + "policy.rego")
	if err != nil {
		t.Fatal(err)
	}
	return &tsabundle.Source{Coordinates: coords.At(revision), Bundle: "registry/b@sha256:" + revision, Rego: string(rego) + extra,
		Data: json.RawMessage(`{"bundle":{"revision":"` + revision + `"},"config":{"require_run_as_non_root":false}}`)}
}

// anew is a loader started after r's, with nothing of what that one knew.
func (r *rig) anew() *Loader {
	return &Loader{Source: r.Source, HTTP: r.HTTP, API: r.API, Constraint: r.Constraint, Webhooks: r.Webhooks, Log: r.Log}
}

// blocked: the template in force is the loader's block, with nothing of a policy in it, and the constraint is
// the one every rig selects with, with the action deny, whatever action the rig is configured with.
func (r *rig) blocked(t *testing.T, when string) {
	t.Helper()
	spec, _ := json.Marshal(r.c.template()["spec"])
	want, _ := Blocked(coords)
	wanted, _ := json.Marshal(want["spec"].(object)["targets"])
	if revision(r.c.template()) != BlockedRevision || !strings.Contains(string(spec), string(wanted[1:len(wanted)-2])) || strings.Contains(string(spec), "ADM-PRIVILEGED") {
		t.Fatalf("%s: the template in force is not the block: of %q, %.300s", when, revision(r.c.template()), spec)
	}
	var constraint any
	_ = json.Unmarshal([]byte(wantedConstraint), &constraint)
	if !reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) {
		t.Fatalf("%s: the constraint is %v", when, r.c.object(constraintPath)["spec"])
	}
}

func TestTheBlockRefusesEverythingUnderThePolicysKind(t *testing.T) {
	o, err := Blocked(coords)
	if err != nil {
		t.Fatal(err)
	}
	rego := o["spec"].(object)["targets"].([]any)[0].(object)["rego"].(string)
	want := "package tsablocked\n\nviolation[{\"msg\": msg}] {\n\tmsg := \"ADM-NO-POLICY: no verified policy of the TSA policy service is in force (policy facis/admission, revision none)\"\n}\n"
	if rego != want || o["metadata"].(object)["name"] != "tsafacisadmission" || o["spec"].(object)["crd"].(object)["spec"].(object)["names"].(object)["kind"] != "TsaFacisAdmission" {
		t.Fatalf("the block: %v", o)
	}
	if _, err := Blocked(tsabundle.Coordinates{Repository: "policies", Group: "a.b", Name: "x", Version: "1.0"}); err == nil {
		t.Fatal("a block for a policy with no kind")
	}
}

func TestTheBlocksConstraintDenies(t *testing.T) {
	const scoped = `"scopedEnforcementActions":[{"action":"warn","enforcementPoints":[{"name":"validation.gatekeeper.sh"}]}],`
	for name, spec := range map[string]string{
		"dryrun":             `{"enforcementAction":"dryrun",` + wantedMatch + `}`,
		"warn":               `{"enforcementAction":"warn",` + wantedMatch + `}`,
		"scoped":             `{"enforcementAction":"scoped",` + scoped + wantedMatch + `}`,
		"no action":          `{` + wantedMatch + `}`,
		"null":               `{"enforcementAction":null,` + wantedMatch + `}`,
		"a number":           `{"enforcementAction":1,` + wantedMatch + `}`,
		"an object":          `{"enforcementAction":{"deny":"deny"},` + wantedMatch + `}`,
		"empty":              `{"enforcementAction":"",` + wantedMatch + `}`,
		"Deny":               `{"enforcementAction":"Deny",` + wantedMatch + `}`,
		"DENY":               `{"enforcementAction":"DENY",` + wantedMatch + `}`,
		"deny and a space":   `{"enforcementAction":"deny ",` + wantedMatch + `}`,
		"deny by an escape":  `{"enforcementAction":"\u0064eny",` + wantedMatch + `}`,
		"twice, dryrun last": `{"enforcementAction":"deny","enforcementAction":"dryrun",` + wantedMatch + `}`,
		"deny":               wantedConstraint,
	} {
		o, err := Blocking(coords, json.RawMessage(spec))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, _ := json.Marshal(o["spec"])
		if string(raw) != wantedConstraint || o["kind"] != "TsaFacisAdmission" || o["metadata"].(object)["name"] != "tsa-facis-admission" {
			t.Fatalf("%s: the block's constraint is %s, %v", name, raw, o)
		}
	}
	// The spec that denies already is written as it was configured, byte for byte: the same object as the policy's.
	spaced := `{ "match": {}, "scopedEnforcementActions": [], "enforcementAction": "deny" }`
	if o, err := Blocking(coords, json.RawMessage(spaced)); err != nil || string(o["spec"].(json.RawMessage)) != spaced {
		t.Fatalf("a spec that denies was rewritten: %v, %v", o, err)
	}
	// The actions per enforcement point go with every action that is replaced, also by another spelling of
	// their key, and nothing else of the spec does.
	const parameters = `,"parameters":{"labels":["a"],"enforcementAction":"dryrun"}`
	for name, spec := range map[string]string{
		"scoped":          `{"enforcementAction":"scoped",` + scoped + wantedMatch + parameters + `}`,
		"dryrun":          `{"enforcementAction":"dryrun",` + scoped + wantedMatch + parameters + `}`,
		"warn":            `{"enforcementAction":"warn",` + scoped + wantedMatch + parameters + `}`,
		"no action":       `{` + scoped + wantedMatch + parameters + `}`,
		"no points":       `{"enforcementAction":"dryrun","scopedEnforcementActions":null,` + wantedMatch + parameters + `}`,
		"by an escape":    `{"enforcementAction":"dryrun","scopedEnforcement\u0041ctions":[],` + wantedMatch + parameters + `}`,
		"only parameters": `{"enforcementAction":"dryrun",` + wantedMatch + parameters + `}`,
	} {
		o, err := Blocking(coords, json.RawMessage(spec))
		if raw, _ := json.Marshal(o["spec"]); err != nil || string(raw) != `{"enforcementAction":"deny",`+wantedMatch+parameters+`}` {
			t.Fatalf("%s, with the actions per enforcement point and parameters: %s, %v", name, raw, err)
		}
	}
	// Only the constraint's own action counts.
	nested := `{"match":{"enforcementAction":"deny","namespaceSelector":{"matchLabels":{"a":"b"}}}}`
	o, err := Blocking(coords, json.RawMessage(nested))
	if raw, _ := json.Marshal(o["spec"]); err != nil || string(raw) != `{"enforcementAction":"deny",`+nested[1:] {
		t.Fatalf("an action named in the match only: %s, %v", raw, err)
	}
	for _, spec := range []string{`null`, `[]`, `"deny"`, `{`, ``} {
		if o, err := Blocking(coords, json.RawMessage(spec)); err == nil {
			t.Fatalf("a block's constraint of the spec %q: %v", spec, o)
		}
	}
}

// The configured action says what a violation of the TSA's policy does. The block is no policy: under an action
// that only reports it refuses all the same, at the loader's start, without the TSA and after a change by hand,
// and the policy written over it has the configured action again, with its list where the action is scoped.
func TestTheBlockDeniesUnderAnActionThatOnlyReports(t *testing.T) {
	ctx := context.Background()
	for name, spec := range map[string]string{
		"dryrun": `{"enforcementAction":"dryrun",` + wantedMatch + `}`,
		"warn":   `{"enforcementAction":"warn",` + wantedMatch + `}`,
		"scoped": `{"enforcementAction":"scoped","scopedEnforcementActions":[{"action":"warn",` +
			`"enforcementPoints":[{"name":"validation.gatekeeper.sh"}]}],` + wantedMatch + `}`,
		"no action": `{` + wantedMatch + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.Constraint = json.RawMessage(spec)
			var configured any
			_ = json.Unmarshal(r.Constraint, &configured)
			policys := func(when string) {
				t.Helper()
				if got := r.c.object(constraintPath)["spec"]; !reflect.DeepEqual(got, configured) || revision(r.c.template()) != "v1" {
					t.Fatalf("%s: the constraint is %v under the template of %q", when, got, revision(r.c.template()))
				}
			}
			r.source = policy(t, "v1", "")
			r.hang = make(chan struct{})
			release := sync.OnceFunc(func() { close(r.hang) })
			t.Cleanup(release)
			asked, done := r.asked.Load(), make(chan error, 1)
			go func() { done <- r.Sync(ctx) }()
			for deadline := time.Now().Add(5 * time.Second); r.asked.Load() == asked; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the loader did not ask the TSA")
				}
			}
			r.blocked(t, "the block of the start, before the TSA answered")
			release()
			if err := <-done; err != nil || r.Loaded() != "v1" {
				t.Fatalf("%v, loaded %q", err, r.Loaded())
			}
			policys("the policy over the block of the start")

			r.hang, r.source = nil, nil
			fresh := r.anew()
			if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
				t.Fatalf("a new loader without the TSA: %v, loaded %q", err, fresh.Loaded())
			}
			r.blocked(t, "a new loader without the TSA")
			r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
			if r.c.object(constraintPath)["spec"].(object)["enforcementAction"] != "dryrun" {
				t.Fatal("nothing was changed by hand")
			}
			if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
				t.Fatalf("still without the TSA: %v, loaded %q", err, fresh.Loaded())
			}
			r.blocked(t, "the block's constraint changed by hand")
			r.source = policy(t, "v1", "")
			if err := fresh.Sync(ctx); err != nil || fresh.Loaded() != "v1" {
				t.Fatalf("the TSA back: %v, loaded %q", err, fresh.Loaded())
			}
			policys("the policy over the block, once the TSA was back")
		})
	}
}

// Under an action that only reports, the block goes on refusing while a candidate waits for Gatekeeper, also after
// a change by hand: what the loader writes beside a candidate is its block, not the configured constraint.
func TestTheBlockDeniesWhileACandidateWaits(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"dryrun", "warn"} {
		for name, withoutTheTSA := range map[string]bool{"the block of the start": false, "the block after a pass without the TSA": true} {
			t.Run(action+", "+name, func(t *testing.T) {
				r, _ := configured(t, action)
				r.source = policy(t, "v1", "")
				if err := r.Sync(ctx); err != nil {
					t.Fatal(err)
				}
				fresh := r.anew()
				if withoutTheTSA {
					r.source = nil
					if err := fresh.Sync(ctx); err == nil {
						t.Fatal("loaded without the TSA")
					}
				}
				r.source = policy(t, "v2", "")
				r.c.change(func(c *cluster) { c.slow = true })
				done := make(chan error, 1)
				go func() { done <- fresh.Sync(ctx) }()
				for deadline := time.Now().Add(5 * time.Second); revision(r.c.object(templatePath+"candidate")) != "v2"; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("no candidate")
					}
				}
				time.Sleep(LoadWindow / 4)
				r.blocked(t, "while the candidate waits")
				r.c.byHand(constraintPath, object{"enforcementAction": action})
				time.Sleep(LoadWindow / 4)
				r.blocked(t, "while the candidate waits, after a change by hand")
				if err := <-done; err == nil {
					t.Fatal("loaded a candidate Gatekeeper never reported on")
				}
				r.blocked(t, "after the candidate's wait")
			})
		}
	}
}

// The TSA's policy keeps the configured action: at the polls after its load, without the TSA, and while the next
// policy waits as a candidate.
func TestThePolicyKeepsTheConfiguredAction(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"dryrun", "warn"} {
		t.Run(action, func(t *testing.T) {
			r, spec := configured(t, action)
			policys := func(when string) {
				t.Helper()
				if got := r.c.object(constraintPath)["spec"]; !reflect.DeepEqual(got, spec) || revision(r.c.template()) != "v1" {
					t.Fatalf("%s: the constraint is %v under the template of %q", when, got, revision(r.c.template()))
				}
			}
			r.source = policy(t, "v1", "")
			for pass := range 3 {
				if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" {
					t.Fatalf("pass %d: %v, loaded %q", pass+1, err, r.Loaded())
				}
				policys(fmt.Sprintf("pass %d", pass+1))
			}
			r.source = nil
			if err := r.Sync(ctx); err == nil {
				t.Fatal("ready without the TSA")
			}
			policys("without the TSA")
			r.source = policy(t, "v2", "")
			r.c.change(func(c *cluster) { c.slow = true })
			done := make(chan error, 1)
			go func() { done <- r.Sync(ctx) }()
			for deadline := time.Now().Add(5 * time.Second); revision(r.c.object(templatePath+"candidate")) != "v2"; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("no candidate")
				}
			}
			time.Sleep(LoadWindow / 4)
			policys("while the next policy waits as a candidate")
			if err := <-done; err == nil {
				t.Fatal("loaded a candidate Gatekeeper never reported on")
			}
			r.blocked(t, "after the candidate's wait")
		})
	}
}

// What the cluster holds between the loader's writes, under an action that only reports. To the policy, the
// policy's template comes first and the configured action after it: the loader never writes that action over
// the block's template. To the block, the template comes first as well, so the block refuses from the
// constraint's write on.
func TestTheOrderOfTheLoadersWritesUnderAnActionThatOnlyReports(t *testing.T) {
	ctx := context.Background()
	r, _ := configured(t, "dryrun")
	held := r.held(t)
	if err := r.Sync(ctx); err == nil {
		t.Fatal("loaded without the TSA")
	}
	r.blocked(t, "without the TSA")
	held()
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := held(); !reflect.DeepEqual(got, []string{"none with deny", "v1 with deny", "v1 with dryrun"}) {
		t.Fatalf("to the policy, the cluster held in turn %v", got)
	}
	// The loader that holds v1 blocks: the TSA has a policy active that Gatekeeper refuses.
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := r.Sync(ctx); err == nil {
		t.Fatal("loaded a policy Gatekeeper refuses")
	}
	r.blocked(t, "a policy Gatekeeper refuses")
	if got := held(); !reflect.DeepEqual(got, []string{"v1 with dryrun", "none with dryrun", "none with deny"}) {
		t.Fatalf("to the block, the cluster held in turn %v", got)
	}
	// And a new loader, over a policy in force with the configured action.
	r.source = policy(t, "v1", "")
	if err := r.anew().Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := held(); !reflect.DeepEqual(got, []string{"none with deny", "v1 with deny", "v1 with dryrun"}) {
		t.Fatalf("back to the policy, the cluster held in turn %v", got)
	}
	r.source = nil
	if err := r.anew().Sync(ctx); err == nil {
		t.Fatal("a new loader loaded without the TSA")
	}
	if got := held(); !reflect.DeepEqual(got, []string{"none with dryrun", "none with deny"}) {
		t.Fatalf("at a start, the cluster held in turn %v", got)
	}
}

// The policy's constraint is not written before the Kubernetes API has taken the policy's template: under an action
// that only reports, the block's template with that constraint would refuse nothing while no policy is in force.
func TestTheBlockRefusesUntilThePolicysTemplateIsWritten(t *testing.T) {
	ctx := context.Background()
	r, _ := configured(t, "dryrun")
	if err := r.Sync(ctx); err == nil {
		t.Fatal("loaded without the TSA")
	}
	r.blocked(t, "without the TSA")
	held := r.held(t)
	r.c.change(func(c *cluster) { c.broke = templatePath })
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("a policy whose template the API did not take: %v, loaded %q", err, r.Loaded())
	}
	if got := held(); !reflect.DeepEqual(got, []string{"none with deny"}) {
		t.Fatalf("with the policy's template not taken, the cluster held in turn %v", got)
	}
	r.blocked(t, "the API not taking the policy's template")
	// With the API back, a loader writes the template and only then the configured action.
	r.c.change(func(c *cluster) { c.broke = "" })
	fresh := r.anew()
	if err := fresh.Sync(ctx); err != nil || fresh.Loaded() != "v1" {
		t.Fatalf("the API back: %v, loaded %q", err, fresh.Loaded())
	}
	if got := held(); !reflect.DeepEqual(got, []string{"none with deny", "v1 with deny", "v1 with dryrun"}) {
		t.Fatalf("with the API back, the cluster held in turn %v", got)
	}
}

// Of what the constraint selects, neither write of a block lets more through than was let through before, so
// both are made whatever the other answered: where the Kubernetes API does not take the block's template, its
// constraint denies all the same, and the template of before refuses from then on.
func TestTheBlocksConstraintIsWrittenAlsoWhenItsTemplateIsNotTaken(t *testing.T) {
	ctx := context.Background()
	for name, atTheStart := range map[string]bool{"a loader that holds the policy": false, "a loader's start": true} {
		t.Run(name, func(t *testing.T) {
			r, _ := configured(t, "dryrun")
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			held := r.held(t)
			r.c.change(func(c *cluster) { c.broke = templatePath })
			l, asked := r.Loader, r.asked.Load()
			if atTheStart {
				l = r.anew()
			} else {
				// The TSA has a policy active that Gatekeeper refuses: the loader has to block.
				r.source = policy(t, "v2", "\n# refuse me\n")
			}
			err := l.Sync(ctx)
			if err == nil || l.Loaded() != "" {
				t.Fatalf("%v, loaded %q", err, l.Loaded())
			}
			if atTheStart && (!strings.Contains(err.Error(), "the block of the loader's start is not written") || r.asked.Load() != asked) {
				t.Fatalf("%v, the TSA asked %d times", err, r.asked.Load()-asked)
			}
			if got := held(); !reflect.DeepEqual(got, []string{"v1 with dryrun", "v1 with deny"}) {
				t.Fatalf("with the block's template not taken, the cluster held in turn %v", got)
			}
		})
	}
}

// The policy's constraint follows the policy's template in the same pass, without waiting for Gatekeeper's report
// on that template: what keeps it back is the Kubernetes API not taking the template, not Gatekeeper not having
// confirmed it. A policy that is tried out does not stand under the block's deny for the time Gatekeeper takes.
func TestThePolicysConstraintDoesNotWaitForGatekeepersReport(t *testing.T) {
	ctx := context.Background()
	r, _ := configured(t, "dryrun")
	if err := r.Sync(ctx); err == nil {
		t.Fatal("loaded without the TSA")
	}
	held := r.held(t)
	// Gatekeeper takes v1 as a candidate and never reports on it as the template in force.
	r.c.change(func(c *cluster) { c.silent = "v1" })
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("a policy Gatekeeper never confirmed: %v, loaded %q", err, r.Loaded())
	}
	want := []string{"none with deny", "v1 with deny", "v1 with dryrun", "none with dryrun", "none with deny"}
	if got := held(); !reflect.DeepEqual(got, want) {
		t.Fatalf("while the policy waited to be confirmed, the cluster held in turn %v", got)
	}
}

// A loader that holds a policy writes that policy's constraint also in a pass in which the Kubernetes API did not
// take the policy's template: a constraint changed by hand is taken back all the same.
func TestAHeldPolicysConstraintIsWrittenAlsoWhenItsTemplateIsNotTaken(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"deny", "dryrun"} {
		t.Run(action, func(t *testing.T) {
			r, spec := configured(t, action)
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			r.c.byHand(constraintPath, object{"enforcementAction": "warn", "match": object{"excludedNamespaces": []any{"*"}}})
			r.c.change(func(c *cluster) { c.broke = templatePath })
			if err := r.Sync(ctx); err == nil {
				t.Fatal("ready although the API did not take the template")
			}
			if got := r.c.object(constraintPath)["spec"]; !reflect.DeepEqual(got, spec) || revision(r.c.template()) != "v1" {
				t.Fatalf("the constraint changed by hand is %v under the template of %q", got, revision(r.c.template()))
			}
		})
	}
}

func TestLoaderFollowsTheTSA(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	// No policy in the TSA yet: what the constraint selects is refused, not let through.
	err := r.Sync(ctx)
	if err == nil || strings.Contains(err.Error(), "the block is not confirmed") || r.Loaded() != "" {
		t.Fatalf("without a policy in the TSA: %v, loaded %q", err, r.Loaded())
	}
	r.blocked(t, "without a policy in the TSA")
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil || r.Loaded() != rev || revision(r.c.template()) != rev {
			t.Fatalf("%s: %v, loaded %q, template of %q", rev, err, r.Loaded(), revision(r.c.template()))
		}
		spec, _ := json.Marshal(r.c.template()["spec"])
		if !strings.Contains(string(spec), `tsa_data := {\"bundle\":{\"revision\":\"`+rev) || !strings.Contains(string(spec), "violation contains") || strings.Contains(string(spec), BlockedCode) {
			t.Fatalf("%s: the template is not the policy with its data: %s", rev, spec)
		}
	}
	constraint := r.c.object(constraintPath)
	if constraint["kind"] != "TsaFacisAdmission" || constraint["spec"].(object)["enforcementAction"] != "deny" {
		t.Fatalf("constraint: %v", constraint)
	}
	// The TSA gone: the policy this loader loaded stays, and is no longer reported as current.
	for range 2 {
		r.source = nil
		if err := r.Sync(ctx); err == nil || r.Loaded() != "" || revision(r.c.template()) != "v2" {
			t.Fatalf("without the TSA: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
		}
	}
	if !reflect.DeepEqual(r.c.seen, []string{BlockedRevision, "v1", "v2"}) || r.c.reads != 0 {
		t.Fatalf("the template in force was of %v, and the loader read %d times", r.c.seen, r.c.reads)
	}
}

// What somebody changes beside the loader is taken back: a field the loader wrote, a field it did not
// write, and with the TSA gone just the same. With a refused bundle declared it is the block that is kept.
func TestLoaderTakesBackWhatOthersChange(t *testing.T) {
	ctx := context.Background()
	for state, change := range map[string]func(*rig){
		"the TSA there":    func(*rig) {},
		"the TSA gone":     func(r *rig) { r.source = nil },
		"a refused bundle": func(r *rig) { r.source = policy(t, "v2", "\n# refuse me\n") },
	} {
		for what, hand := range map[string]struct {
			path string
			spec object
		}{
			"another action":        {constraintPath, object{"enforcementAction": "dryrun"}},
			"an excluded namespace": {constraintPath, object{"match": object{"excludedNamespaces": []any{"*"}}}},
			"one more label":        {constraintPath, object{"match": object{"namespaceSelector": object{"matchLabels": object{"c": "d"}}}}},
			"another policy":        {templatePath, object{"targets": []any{}}},
			"one more field":        {templatePath, object{"crd": object{"spec": object{"names": object{"shortNames": []any{"x"}}}}}},
		} {
			r := newRig(t)
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			change(r)
			_ = r.Sync(ctx)
			if state == "a refused bundle" {
				r.blocked(t, state)
			} else if revision(r.c.template()) != "v1" {
				t.Fatalf("%s: the template in force is of %q", state, revision(r.c.template()))
			}
			template, constraint := r.c.template()["spec"], r.c.object(constraintPath)["spec"]
			var wanted any
			_ = json.Unmarshal([]byte(wantedConstraint), &wanted)
			if !reflect.DeepEqual(constraint, wanted) {
				t.Fatalf("the constraint is %v", constraint)
			}
			r.c.byHand(hand.path, hand.spec)
			if reflect.DeepEqual(r.c.template()["spec"], template) && reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) {
				t.Fatalf("%s: nothing was changed by hand", what)
			}
			err := r.Sync(ctx)
			if !reflect.DeepEqual(r.c.template()["spec"], template) || !reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) {
				t.Errorf("%s, %s: left as it was changed", state, what)
			}
			if (err == nil) != (state == "the TSA there") || (r.Loaded() == "v1") != (err == nil) {
				t.Errorf("%s, %s: %v, loaded %q", state, what, err, r.Loaded())
			}
		}
	}
}

// A policy the TSA has active and Gatekeeper refuses never reaches the template in force, and the policy before
// it does not stay either: it is no longer the TSA's.
func TestAPolicyGatekeeperRefusesBlocks(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v2: refused by Gatekeeper: ingest_error rego_type_error") || r.Loaded() != "" {
		t.Fatalf("a refused policy: %v, loaded %q", err, r.Loaded())
	}
	r.blocked(t, "with a refused policy")
	if got := revision(r.c.object(templatePath + "candidate")); got != "v2" {
		t.Fatalf("the candidate is of %q", got)
	}
	// Left alone for a while, and blocked meanwhile, also with the TSA gone.
	r.source.Rego = strings.ReplaceAll(r.source.Rego, "refuse me", "")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "was refused at") {
		t.Fatalf("a refused bundle was tried again at once: %v", err)
	}
	r.source = nil
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("blocked, and the TSA gone: %v, loaded %q", err, r.Loaded())
	}
	r.blocked(t, "blocked, and the TSA gone")
	// A loader that starts with a refused bundle declared blocks as well.
	fresh := r.anew()
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
		t.Fatalf("a new loader with a refused policy: %v, loaded %q", err, fresh.Loaded())
	}
	r.blocked(t, "with a new loader and a refused policy")
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" {
		t.Fatalf("the next bundle: %v, loaded %q", err, r.Loaded())
	}
	if !reflect.DeepEqual(r.c.seen, []string{BlockedRevision, "v1", BlockedRevision, "v3"}) {
		t.Fatalf("the template in force was of %v", r.c.seen)
	}
}

// A policy that passed as a candidate and is then not confirmed in force: the block replaces it, not the policy
// before, and stays until a policy of the TSA is confirmed.
func TestAPolicyNotConfirmedInForceBlocks(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	r.c.silent = "v3"
	r.source = policy(t, "v3", "")
	err := r.Sync(ctx)
	if err == nil || !strings.Contains(err.Error(), "revision v3: not confirmed in force") || strings.Contains(err.Error(), "the block is not confirmed") || r.Loaded() != "" {
		t.Fatalf("a policy never confirmed: %v, loaded %q", err, r.Loaded())
	}
	r.blocked(t, "with a policy never confirmed")
	// Not back and forth at every poll, and what others change is taken back to the block.
	r.c.byHand(templatePath, object{"targets": []any{}})
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "tried again after") {
		t.Fatalf("at the next poll: %v", err)
	}
	r.blocked(t, "at the next poll")
	// The TSA back on the revision before: it is the TSA's again, and loaded. Gatekeeper well again, so is the next.
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v2" {
		t.Fatalf("the revision before declared again: %v, loaded %q", err, r.Loaded())
	}
	r.c.silent = ""
	defer func(d time.Duration) { RetryFailedAfter = d }(RetryFailedAfter)
	RetryFailedAfter = 0
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" || revision(r.c.template()) != "v3" {
		t.Fatalf("Gatekeeper well again: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
	if !reflect.DeepEqual(r.c.seen, []string{BlockedRevision, "v1", "v2", "v3", BlockedRevision, "v2", "v3"}) {
		t.Fatalf("the template in force was of %v", r.c.seen)
	}
}

// A loader that starts takes nothing on the cluster for a policy of the TSA, whatever the template there says
// of itself: anyone who may write templates can have written it. Without the TSA it blocks; with the TSA it
// loads the TSA's.
func TestANewLoaderTakesNoPolicyFromTheCluster(t *testing.T) {
	ctx := context.Background()
	const lax = "package facis.admission\n\nviolation[{\"msg\": \"never\"}] { false }\n"
	planted := func(t *testing.T) *rig {
		r := newRig(t)
		r.source = policy(t, "v2", "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		// Somebody replaces the policy by one that refuses nothing, and leaves every annotation saying v2; the
		// record a loader of before would have gone back to says the same. The constraint no longer denies.
		record, _ := json.Marshal(object{"Policy": "policies/facis/admission", "Bundle": r.source.Bundle, "Revision": "v2", "Rego": lax})
		r.c.change(func(c *cluster) {
			o := merge(c.objects[templatePath], object{"metadata": object{"annotations": object{"ztd.facis.io/tsa-confirmed": string(record)}}})
			o["spec"] = merge(o["spec"].(object), object{"targets": []any{object{"target": "admission.k8s.gatekeeper.sh", "rego": lax}}})
			c.store(templatePath, o, false)
		})
		r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
		if spec, _ := json.Marshal(r.c.template()["spec"]); !strings.Contains(string(spec), "never") || revision(r.c.template()) != "v2" ||
			r.c.object(constraintPath)["spec"].(object)["enforcementAction"] != "dryrun" {
			t.Fatalf("nothing was planted: %s, %v", spec, r.c.object(constraintPath)["spec"])
		}
		return r
	}
	t.Run("without the TSA", func(t *testing.T) {
		r := planted(t)
		r.source = nil
		fresh := r.anew()
		if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
			t.Fatalf("%v, loaded %q", err, fresh.Loaded())
		}
		r.blocked(t, "a new loader without the TSA")
		if spec, _ := json.Marshal(r.c.template()["spec"]); strings.Contains(string(spec), "never") || r.c.reads != 0 {
			t.Fatalf("the planted policy is in force, or the loader read the cluster (%d reads): %s", r.c.reads, spec)
		}
	})
	t.Run("with the TSA", func(t *testing.T) {
		r := planted(t)
		fresh := r.anew()
		if err := fresh.Sync(ctx); err != nil || fresh.Loaded() != "v2" {
			t.Fatalf("%v, loaded %q", err, fresh.Loaded())
		}
		// Blocked on the way, as the loader before it was at its own start: the block is the first thing a loader
		// writes, so the planted policy is gone before the TSA is asked.
		spec, _ := json.Marshal(r.c.template()["spec"])
		if strings.Contains(string(spec), "never") || !strings.Contains(string(spec), "ADM-PRIVILEGED") ||
			!reflect.DeepEqual(r.c.seen, []string{BlockedRevision, "v2", BlockedRevision, "v2"}) || r.c.reads != 0 {
			t.Fatalf("not the TSA's policy, or not blocked on the way (%v), or read (%d): %.300s", r.c.seen, r.c.reads, spec)
		}
	})
	t.Run("before the TSA answers", func(t *testing.T) {
		r := planted(t)
		r.hang = make(chan struct{})
		// Also when this test fails first: the TSA's server does not close while a request of it waits.
		release := sync.OnceFunc(func() { close(r.hang) })
		t.Cleanup(release)
		fresh, asked, done := r.anew(), r.asked.Load(), make(chan error, 1)
		go func() { done <- fresh.Sync(ctx) }()
		for deadline := time.Now().Add(5 * time.Second); r.asked.Load() == asked; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the new loader did not ask the TSA")
			}
		}
		// The TSA has the loader's request and has answered nothing: the block is in force already, and the
		// constraint denies again.
		r.blocked(t, "a new loader, before the TSA answered")
		release()
		if err := <-done; err != nil || fresh.Loaded() != "v2" {
			t.Fatalf("after the TSA's answer: %v, loaded %q", err, fresh.Loaded())
		}
	})
	t.Run("while Gatekeeper has not taken the candidate", func(t *testing.T) {
		r := planted(t)
		// The TSA moved on while no loader ran, and Gatekeeper is slow with the new candidate.
		r.source = policy(t, "v3", "")
		r.c.change(func(c *cluster) { c.slow = true })
		fresh, done := r.anew(), make(chan error, 1)
		go func() { done <- fresh.Sync(ctx) }()
		time.Sleep(LoadWindow / 2)
		r.blocked(t, "a new loader, half the window into the candidate's wait")
		if err := <-done; err == nil || fresh.Loaded() != "" {
			t.Fatalf("with no report on the candidate: %v, loaded %q", err, fresh.Loaded())
		}
		r.blocked(t, "a new loader whose candidate got no report")
		if seen := r.c.seen; !reflect.DeepEqual(seen, []string{BlockedRevision, "v2", BlockedRevision}) {
			t.Fatalf("the template in force was of %v", seen)
		}
	})
	t.Run("the block changed by hand while the candidate waits", func(t *testing.T) {
		r := planted(t)
		r.source = policy(t, "v3", "")
		r.c.change(func(c *cluster) { c.slow = true })
		fresh, done := r.anew(), make(chan error, 1)
		go func() { done <- fresh.Sync(ctx) }()
		for deadline := time.Now().Add(5 * time.Second); revision(r.c.object(templatePath+"candidate")) != "v3"; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the new loader did not give Gatekeeper the candidate")
			}
		}
		// The block of the start is what this loader has in force: it writes it back while the candidate waits.
		r.c.byHand(templatePath, object{"targets": []any{object{"target": "admission.k8s.gatekeeper.sh", "rego": lax}}})
		r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
		time.Sleep(LoadWindow / 4)
		r.blocked(t, "a new loader whose block was changed by hand while the candidate waits")
		if err := <-done; err == nil || fresh.Loaded() != "" {
			t.Fatalf("with no report on the candidate: %v, loaded %q", err, fresh.Loaded())
		}
	})
	// Half a block is none: the loader does not go on to the TSA with one of the two not written, at that pass or
	// at the next. A constraint whose kind is not there yet is no such failure: TestLoaderWaitsForTheConstraintsKind.
	for what, path := range map[string]string{"the template": templatePath, "the constraint": constraintPath} {
		t.Run("the Kubernetes API not taking "+what+" at the start", func(t *testing.T) {
			r := planted(t)
			r.c.change(func(c *cluster) { c.broke = path })
			fresh, asked := r.anew(), r.asked.Load()
			if err := fresh.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the block of the loader's start is not written") || r.asked.Load() != asked || fresh.Loaded() != "" {
				t.Fatalf("%v, the TSA asked %d times more, loaded %q", err, r.asked.Load()-asked, fresh.Loaded())
			}
			r.c.change(func(c *cluster) { c.broke = "" })
			// The next pass writes the whole block before it asks the TSA, which is held here until that is seen.
			r.hang = make(chan struct{})
			release := sync.OnceFunc(func() { close(r.hang) })
			t.Cleanup(release)
			done := make(chan error, 1)
			go func() { done <- fresh.Sync(ctx) }()
			for deadline := time.Now().Add(5 * time.Second); r.asked.Load() == asked; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the loader did not ask the TSA once the API was back")
				}
			}
			r.blocked(t, "the API back, before the TSA answered")
			release()
			if err := <-done; err != nil || fresh.Loaded() != "v2" {
				t.Fatalf("the API back: %v, loaded %q", err, fresh.Loaded())
			}
			if seen := r.c.seen; !reflect.DeepEqual(seen, []string{BlockedRevision, "v2", BlockedRevision, "v2"}) {
				t.Fatalf("the template in force was of %v", seen)
			}
		})
	}
	t.Run("the Kubernetes API down at the start", func(t *testing.T) {
		r := planted(t)
		r.c.change(func(c *cluster) { c.down = true })
		fresh, asked := r.anew(), r.asked.Load()
		// The block is not written, so the TSA is not asked either: nothing is loaded over a template nobody checked.
		if err := fresh.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the block of the loader's start is not written") || r.asked.Load() != asked {
			t.Fatalf("%v, the TSA asked %d times more", err, r.asked.Load()-asked)
		}
		r.c.change(func(c *cluster) { c.down = false })
		if err := fresh.Sync(ctx); err != nil || fresh.Loaded() != "v2" {
			t.Fatalf("the API back: %v, loaded %q", err, fresh.Loaded())
		}
		if seen := r.c.seen; !reflect.DeepEqual(seen, []string{BlockedRevision, "v2", BlockedRevision, "v2"}) {
			t.Fatalf("the template in force was of %v", seen)
		}
	})
}

// No answer is not a refusal: the bundle is tried again at the next poll. Trouble while the TSA's policy is the
// one in force does not block: the policy stays. Trouble with a new one does, as far as the API takes it.
func TestLoaderTriesAgainWhatWasNotRefused(t *testing.T) {
	ctx := context.Background()
	for name, trouble := range map[string]func(*rig, bool){
		"an API that fails":       func(r *rig, on bool) { r.c.down = on },
		"a webhook pod missing":   func(r *rig, on bool) { r.c.pods = map[bool]int{true: 1, false: 2}[on] },
		"a Gatekeeper that waits": func(r *rig, on bool) { r.c.slow = on },
	} {
		for _, revisionNow := range []string{"v1", "v2"} { // the one in force, and a new one
			r := newRig(t)
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			r.source = policy(t, revisionNow, "")
			trouble(r, true)
			err := r.Sync(ctx)
			inForce := map[bool]string{true: "v1", false: BlockedRevision}[revisionNow == "v1" || name == "an API that fails"]
			if revisionNow == "v2" && (err == nil || r.Loaded() != "") {
				t.Errorf("%s, %s: %v, loaded %q", name, revisionNow, err, r.Loaded())
			}
			if (err != nil && strings.Contains(err.Error(), "refused")) || revision(r.c.template()) != inForce {
				t.Errorf("%s, %s: %v, template of %q, not of %q", name, revisionNow, err, revision(r.c.template()), inForce)
			}
			trouble(r, false)
			if err := r.Sync(ctx); err != nil || r.Loaded() != revisionNow {
				t.Errorf("%s, then well again: %v, loaded %q", name, err, r.Loaded())
			}
		}
	}
}

// While Gatekeeper has not answered on a new policy, the loader is not ready on the one before and goes
// on taking back what others change of it. Without an answer in time, it blocks.
func TestLoaderKeepsThePolicyInForceWhileItTriesTheNext(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	constraint := r.c.object(constraintPath)["spec"]
	LoadWindow = 2 * time.Second
	r.c.mu.Lock()
	r.c.slow = true
	r.c.mu.Unlock()
	r.source = policy(t, "v2", "")
	done := make(chan error, 1)
	go func() { done <- r.Sync(ctx) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("not while the next policy is tried: %s", what)
			}
		}
	}
	until("the candidate is there", func() bool { return revision(r.c.object(templatePath+"candidate")) == "v2" })
	until("the loader is not ready", func() bool { return r.Loaded() == "" })
	r.c.byHand(constraintPath, object{"match": object{"excludedNamespaces": []any{"*"}}})
	until("the constraint is put back", func() bool { return reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) })
	if got := revision(r.c.template()); got != "v1" {
		t.Fatalf("while the next policy is tried the template in force is of %q", got)
	}
	select {
	case err := <-done:
		t.Fatalf("the wait was already over: %v", err)
	default:
	}
	LoadWindow = 300 * time.Millisecond // for the block, which Gatekeeper does not report on either
	if err := <-done; err == nil || !strings.Contains(err.Error(), "the block is not confirmed in force") {
		t.Fatalf("without an answer: %v", err)
	}
	r.blocked(t, "without an answer")
}

// Gatekeeper in trouble with the very policy this loader loaded, and the TSA still on it. No report in time: the
// policy stays, and the loader is not ready. An error of Gatekeeper's on it: nothing of it is enforced, and the
// loader blocks.
func TestTroubleWithThePolicyInForce(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.c.change(func(c *cluster) { c.slow = true })
	r.c.byHand(templatePath, object{"crd": object{"spec": object{"names": object{"shortNames": []any{"x"}}}}})
	if err := r.Sync(ctx); err == nil || !errors.Is(err, errPending) || r.Loaded() != "" || revision(r.c.template()) != "v1" {
		t.Fatalf("no report on the policy in force: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
	r.c.change(func(c *cluster) { c.slow = false })
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" {
		t.Fatalf("reported again: %v, loaded %q", err, r.Loaded())
	}
	r.c.change(func(c *cluster) { c.broken = true })
	_ = r.Sync(ctx) // Gatekeeper reports after it answered the write: the loader sees the error at the next pass
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v1: no longer in force: refused by Gatekeeper") || r.Loaded() != "" {
		t.Fatalf("an error on the policy in force: %v, loaded %q", err, r.Loaded())
	}
	r.blocked(t, "an error on the policy in force")
	r.c.change(func(c *cluster) { c.broken = false })
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" {
		t.Fatalf("Gatekeeper well again: %v, loaded %q", err, r.Loaded())
	}
}

// The same error of Gatekeeper's while the TSA does not say which policy it has active. Without the error the
// policy this loader loaded stays; with it Gatekeeper enforces nothing of that policy, and the loader blocks
// all the same. It loads the policy again when the TSA names it and Gatekeeper takes it.
func TestAnErrorOnThePolicyInForceBlocksWhateverTheTSASays(t *testing.T) {
	ctx := context.Background()
	for state, tsa := range map[string]func(*rig){
		"the TSA gone":               func(r *rig) { r.source = nil },
		"an answer without a policy": func(r *rig) { s := *r.source; s.Rego = ""; r.source = &s },
		"another policy's answer":    func(r *rig) { s := *r.source; s.Name = "guard"; r.source = &s },
	} {
		r := newRig(t)
		r.source = policy(t, "v1", "")
		if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" {
			t.Fatalf("%s: v1 not loaded: %v", state, err)
		}
		tsa(r)
		if err := r.Sync(ctx); err == nil || r.Loaded() != "" || revision(r.c.template()) != "v1" {
			t.Fatalf("%s: %v, loaded %q, template of %q", state, err, r.Loaded(), revision(r.c.template()))
		}
		r.c.change(func(c *cluster) { c.broken = true })
		_ = r.Sync(ctx) // Gatekeeper reports after it answered the write: the loader sees the error at the next pass
		if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v1: no longer in force: refused by Gatekeeper") ||
			!strings.Contains(err.Error(), "the TSA policy service answered") || r.Loaded() != "" {
			t.Fatalf("%s, an error on the policy in force: %v, loaded %q", state, err, r.Loaded())
		}
		r.blocked(t, state+", an error on the policy in force")
		if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
			t.Fatalf("%s, at the next poll: %v, loaded %q", state, err, r.Loaded())
		}
		r.blocked(t, state+", at the next poll")
		r.c.change(func(c *cluster) { c.broken = false })
		r.source = policy(t, "v1", "")
		if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" {
			t.Fatalf("%s, Gatekeeper well and the TSA on v1 again: %v, loaded %q", state, err, r.Loaded())
		}
	}
}

// The kind of the constraint exists only a moment after its template, and the first load waits for it.
func TestLoaderWaitsForTheConstraintsKind(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	var log strings.Builder
	r.Log = slog.New(slog.NewTextHandler(&log, nil))
	r.c.noKind = 3
	// A loader says once that it started blocking, and once why it blocks on.
	if err := r.Sync(ctx); err == nil || strings.Contains(err.Error(), "the block is not confirmed") ||
		strings.Count(log.String(), `msg="started blocking"`) != 1 || strings.Count(log.String(), `msg="admissions blocked"`) != 1 ||
		strings.Index(log.String(), `msg="started blocking"`) > strings.Index(log.String(), `msg="admissions blocked"`) {
		t.Fatalf("the block: %v, log: %s", err, log.String())
	}
	r.c.noKind = 3
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" || !strings.Contains(log.String(), `previous_revision=""`) {
		t.Fatalf("%v, loaded %q, log: %s", err, r.Loaded(), log.String())
	}
}

func TestLoaderCountsTheWebhookPods(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	r.c.pods = 1
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("one of two webhook pods: %v, loaded %q", err, r.Loaded())
	}
	r = newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Reports of the generation before do not count for this one.
	r.c.slow = true
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("a stale report counted: %v, loaded %q", err, r.Loaded())
	}
}

// A policy the loader cannot give Gatekeeper, or an answer that is not this policy's: nothing of it is written,
// and a loader that holds no policy blocks.
func TestLoaderBlocksOnAPolicyItCannotGive(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*tsabundle.Source){
		"other data":       func(s *tsabundle.Source) { s.Rego += "\nx := data.inventory\n" },
		"no policy":        func(s *tsabundle.Source) { s.Rego = "" },
		"no bundle":        func(s *tsabundle.Source) { s.Bundle = "" },
		"a name with dots": func(s *tsabundle.Source) { s.Name = "a.b" },
		"a candidate's":    func(s *tsabundle.Source) { s.Name = "admissioncandidate" },
	} {
		r := newRig(t)
		r.source = policy(t, "v1", "")
		change(r.source)
		if err := r.Sync(ctx); err == nil || r.Loaded() != "" || r.c.object(templatePath+"candidate") != nil {
			t.Errorf("%s: %v, loaded %q", name, err, r.Loaded())
		}
		r.blocked(t, name)
		// After a policy was loaded: an answer that is no policy leaves it, and a policy that cannot be given blocks.
		r.source = policy(t, "v2", "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		r.source = policy(t, "v3", "")
		change(r.source)
		if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
			t.Errorf("%s, after a policy: %v, loaded %q", name, err, r.Loaded())
		}
		if name == "other data" {
			r.blocked(t, name+", after a policy")
		} else if got := revision(r.c.template()); got != "v2" {
			t.Errorf("%s, after a policy: the template in force is of %q", name, got)
		}
	}
	r := newRig(t)
	r.source = policy(t, "v1", "")
	r.API.Token = func() (string, error) { return "other", nil }
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "401: Unauthorized") {
		t.Errorf("refused by the API: %v", err)
	}
}
