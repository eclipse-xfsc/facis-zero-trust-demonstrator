package gatekeeperload

import (
	"context"
	"encoding/json"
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
	down    bool // the API answers 500
	// readOnly: the API answers the loader's writes 500, and its reads as ever
	readOnly bool
	noKind   int // so many requests come before the API server knows the constraint's kind
	// silent is the revision whose template in force Gatekeeper never reports on; it takes it as a candidate.
	silent string
	// stop is called once the template in force has been written in full as revision stopOn, by apply and by
	// replacing its spec: the loader waiting on it is stopped while none of its requests is on the way.
	stopOn  string
	stop    func()
	written int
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
	if c.stop == nil || r.Method != http.MethodPatch || r.URL.Path != templatePath || revision(c.objects[templatePath]) != c.stopOn {
		return
	}
	if c.written++; c.written == 2 {
		c.stop()
		c.stop = nil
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
	case c.down:
		refuse(http.StatusInternalServerError, "etcd")
		return
	case r.Header.Get("Authorization") != "Bearer token":
		refuse(http.StatusUnauthorized, "Unauthorized")
		return
	case r.Method == http.MethodGet && r.URL.Path == templatePath:
		if now == nil {
			refuse(http.StatusNotFound, "not found")
			return
		}
		_ = json.NewEncoder(w).Encode(now)
		return
	case r.Method != http.MethodPatch || r.URL.Query().Get("fieldManager") != "tsa-policy-loader":
		refuse(http.StatusBadRequest, "not a write of the loader")
		return
	case c.readOnly:
		refuse(http.StatusInternalServerError, "etcd")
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
		if strings.Contains(string(spec), "refuse me") {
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

// annotate changes the annotations of the template in force as somebody beside the loader would.
func (c *cluster) annotate(change func(annotations object)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(c.objects[templatePath]["metadata"].(object)["annotations"].(object))
}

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

const wantedConstraint = `{"enforcementAction":"deny","match":{"namespaceSelector":{"matchLabels":{"a":"b"}}}}`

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

func TestLoaderFollowsTheTSA(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" || r.c.writes != 0 {
		t.Fatalf("without a policy in the TSA: %v, loaded %q, %d writes", err, r.Loaded(), r.c.writes)
	}
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil || r.Loaded() != rev || revision(r.c.template()) != rev {
			t.Fatalf("%s: %v, loaded %q, template of %q", rev, err, r.Loaded(), revision(r.c.template()))
		}
		spec, _ := json.Marshal(r.c.template()["spec"])
		if !strings.Contains(string(spec), `tsa_data := {\"bundle\":{\"revision\":\"`+rev) || !strings.Contains(string(spec), "violation contains") {
			t.Fatalf("%s: the template is not the policy with its data: %s", rev, spec)
		}
	}
	constraint := r.c.object(constraintPath)
	if constraint["kind"] != "TsaFacisAdmission" || constraint["spec"].(object)["enforcementAction"] != "deny" {
		t.Fatalf("constraint: %v", constraint)
	}
	// The TSA gone: what is loaded stays, and is no longer reported as current.
	r.source = nil
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" || revision(r.c.template()) != "v2" {
		t.Fatalf("without the TSA: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
}

// What somebody changes beside the loader is taken back: a field the loader wrote, a field it did not
// write, and with the TSA gone or a refused bundle declared just the same.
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
			template, constraint := r.c.template()["spec"], r.c.object(constraintPath)["spec"]
			var wanted any
			_ = json.Unmarshal([]byte(wantedConstraint), &wanted)
			if !reflect.DeepEqual(constraint, wanted) {
				t.Fatalf("the constraint is %v", constraint)
			}
			change(r)
			_ = r.Sync(ctx)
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

func TestAPolicyGatekeeperRefusesNeverReplacesTheOneInForce(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	inForce, _ := json.Marshal(r.c.template())
	unchanged := func(when string) {
		t.Helper()
		if now, _ := json.Marshal(r.c.template()); string(now) != string(inForce) {
			t.Fatalf("%s the template in force changed: of %q", when, revision(r.c.template()))
		}
	}
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v2: refused by Gatekeeper: ingest_error rego_type_error") || r.Loaded() != "" {
		t.Fatalf("a refused policy: %v, loaded %q", err, r.Loaded())
	}
	unchanged("with a refused policy")
	if got := revision(r.c.object(templatePath + "candidate")); got != "v2" {
		t.Fatalf("the candidate is of %q", got)
	}
	// Left alone for a while; another bundle is tried at once.
	r.source.Rego = strings.ReplaceAll(r.source.Rego, "refuse me", "")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "was refused at") {
		t.Fatalf("a refused bundle was tried again at once: %v", err)
	}
	// A loader that starts with a refused bundle declared leaves the policy in force as it is.
	fresh := *r.Loader
	fresh.held, fresh.failed.bundle, fresh.stored = nil, "", nil
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
		t.Fatalf("a new loader with a refused policy: %v, loaded %q", err, fresh.Loaded())
	}
	unchanged("with a new loader and a refused policy")
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" {
		t.Fatalf("the next bundle: %v, loaded %q", err, r.Loaded())
	}
}

// A policy that passed as a candidate and is then not confirmed in force: the last confirmed one is given
// back, and stays until the next is confirmed.
func TestLoaderGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	confirmed, _ := json.Marshal(r.c.template()["spec"])
	r.c.silent = "v3"
	r.source = policy(t, "v3", "")
	err := r.Sync(ctx)
	if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) || revision(r.c.template()) != "v2" {
		t.Fatalf("the template in force is of %q, not of the last one confirmed", revision(r.c.template()))
	}
	if err == nil || !strings.Contains(err.Error(), "revision v3: not confirmed in force") || r.Loaded() != "" {
		t.Fatalf("a policy never confirmed: %v, loaded %q", err, r.Loaded())
	}
	// Not back and forth at every poll, and what others change is taken back to the confirmed policy.
	r.c.byHand(templatePath, object{"targets": []any{}})
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "tried again after") || revision(r.c.template()) != "v2" {
		t.Fatalf("at the next poll: %v, template of %q", err, revision(r.c.template()))
	}
	if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) {
		t.Fatal("the confirmed policy was not kept")
	}
	// The TSA back on the confirmed revision is loaded at once; Gatekeeper well again, so is the next.
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v2" {
		t.Fatalf("the confirmed policy declared again: %v, loaded %q", err, r.Loaded())
	}
	r.c.silent = ""
	defer func(d time.Duration) { RetryFailedAfter = d }(RetryFailedAfter)
	RetryFailedAfter = 0
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" || revision(r.c.template()) != "v3" {
		t.Fatalf("Gatekeeper well again: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
}

// A loader stopped while Gatekeeper had not confirmed the next policy leaves that one in force. The loader
// after it finds the last confirmed one on the cluster, and gives it back.
// stoppedHalfWay is a cluster on which v2 was confirmed and v3, written over it, was not: the loader that wrote
// it was stopped while it waited. anew is a loader started after it, and givenBack fails unless v2 is in force again.
func stoppedHalfWay(t *testing.T) (r *rig, anew func() *Loader, givenBack func(when string)) {
	t.Helper()
	ctx := context.Background()
	r = newRig(t)
	anew = func() *Loader {
		l := r.Loader
		return &Loader{Source: l.Source, HTTP: l.HTTP, API: l.API, Constraint: l.Constraint, Webhooks: l.Webhooks, Log: l.Log}
	}
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	confirmed, _ := json.Marshal(r.c.template()["spec"])
	givenBack = func(when string) {
		t.Helper()
		if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) || revision(r.c.template()) != "v2" {
			t.Fatalf("%s the template in force is of %q, not of the last one confirmed", when, revision(r.c.template()))
		}
	}
	r.c.silent = "v3"
	r.source = policy(t, "v3", "")
	stopped, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	r.c.stopOn, r.c.stop = "v3", stop
	if err := r.Sync(stopped); err == nil || stopped.Err() == nil || revision(r.c.template()) != "v3" {
		t.Fatalf("the loader was not stopped half way: %v, template of %q", err, revision(r.c.template()))
	}
	return r, anew, givenBack
}

// A loader started with a policy in force that nobody confirmed, and without the TSA, cannot ask what is active:
// it still puts the last confirmed policy back, which the cluster holds, and is not ready.
func TestANewLoaderWithoutTheTSAGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx := context.Background()
	for name, gone := range map[string]func(*rig){
		"no answer":                  func(r *rig) { r.source = nil },
		"an answer without a policy": func(r *rig) { r.source = &tsabundle.Source{Coordinates: coords.At("v9"), Bundle: "x"} },
		"another policy's": func(r *rig) {
			other := *policy(t, "v3", "\n# v3\n")
			other.Name = "other"
			r.source = &other
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, anew, givenBack := stoppedHalfWay(t)
			active := r.source
			gone(r)
			l := anew()
			if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service") || l.Loaded() != "" {
				t.Fatalf("a new loader without the TSA: %v, loaded %q", err, l.Loaded())
			}
			givenBack("after a new loader without the TSA")
			// A change by hand is taken back all the same.
			r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
			if err := l.Sync(ctx); err == nil || r.c.object(constraintPath)["spec"].(object)["enforcementAction"] != "deny" {
				t.Fatalf("a change by hand without the TSA: %v", err)
			}
			givenBack("at the next poll without the TSA")
			// The TSA back, and Gatekeeper reporting: the policy that was never confirmed is loaded.
			r.source, r.c.silent = active, ""
			if err := l.Sync(ctx); err != nil || l.Loaded() != "v3" || revision(r.c.template()) != "v3" {
				t.Fatalf("the TSA back: %v, loaded %q", err, l.Loaded())
			}
		})
	}
	// With no record of a confirmed policy on the cluster, one that cannot be read, or one that is not whole, there is
	// nothing to go back to: nothing is written. Nor is there with a policy that is not this loader's, by the
	// template's name of it or by the record's, however alike the names; nor with a record larger than the loader
	// writes, by its bundle address or by its Rego. The loader says which it was.
	record := func(change func(string) string) func(object) {
		return func(a object) { a[ConfirmedAnnotation] = change(a[ConfirmedAnnotation].(string)) }
	}
	replace := func(old, new string) func(object) {
		return record(func(s string) string { return strings.Replace(s, old, new, 1) })
	}
	for name, c := range map[string]struct {
		lose func(annotations object)
		why  string
	}{
		"no record":                               {func(a object) { delete(a, ConfirmedAnnotation) }, "the template has no record of a confirmed policy"},
		"a record cut off":                        {record(func(s string) string { return s[:40] }), "the record of the confirmed policy cannot be read"},
		"a template of another policy":            {func(a object) { a[PolicyAnnotation] = "other/facis/admission" }, "the template is of policy"},
		"a template that names none":              {func(a object) { delete(a, PolicyAnnotation) }, "the template is of policy"},
		"a template named in another case":        {func(a object) { a[PolicyAnnotation] = "Policies/facis/admission" }, "the template is of policy"},
		"a template named longer":                 {func(a object) { a[PolicyAnnotation] = "policies/facis/admission-two" }, "the template is of policy"},
		"a template named at length":              {func(a object) { a[PolicyAnnotation] = strings.Repeat("p", 100<<10) }, "the template is of policy"},
		"a record named at length":                {replace(`"Policy":"policies/facis/admission"`, `"Policy":"`+strings.Repeat("p", 100<<10)+`"`), "the record is of policy"},
		"a record named in another case":          {replace(`"Policy":"policies/facis/admission"`, `"Policy":"Policies/facis/admission"`), "the record is of policy"},
		"a record named longer":                   {replace(`"Policy":"policies/facis/admission"`, `"Policy":"policies/facis/admission-two"`), "the record is of policy"},
		"a record with too long a bundle address": {replace(`"Bundle":"registry/b@sha256:v2"`, `"Bundle":"`+strings.Repeat("b", 60<<10)+`"`), "bytes of annotations beside the record"},
		"a record with too much Rego":             {replace(`"Rego":"`, `"Rego":"# `+strings.Repeat("x", 200<<10)+`\n`), "its record takes"},
		"a record of another policy":              {replace(`"Policy":"policies/facis/admission"`, `"Policy":"other/facis/admission"`), "the record is of policy"},
		"a record that names no policy":           {replace(`"Policy":"policies/facis/admission",`, ``), "the record is of policy"},
		"a record without a revision":             {replace(`"Revision":"v2"`, `"Revision":""`), "the record lacks the revision, the bundle or the Rego"},
		"a record of no revision":                 {replace(`"Revision":"v2"`, `"Revision":"../v2"`), "the record lacks the revision, the bundle or the Rego"},
		"a record without a bundle":               {replace(`"Bundle":"registry/b@sha256:v2"`, `"Bundle":""`), "the record lacks the revision, the bundle or the Rego"},
		"a record without the Rego": {record(func(string) string {
			return `{"Policy":"policies/facis/admission","Bundle":"registry/b@sha256:v2","Revision":"v2"}`
		}), "the record lacks the revision, the bundle or the Rego"},
	} {
		r, anew, _ := stoppedHalfWay(t)
		before, _ := json.Marshal(r.c.template()["metadata"])
		r.c.annotate(c.lose)
		if now, _ := json.Marshal(r.c.template()["metadata"]); string(now) == string(before) {
			t.Fatalf("%s: the case changed nothing of the template", name)
		}
		var log strings.Builder
		r.Log = slog.New(slog.NewTextHandler(&log, nil))
		r.source = nil
		writes, asked := r.c.writes, r.asked.Load()
		if err := anew().Sync(ctx); err == nil || r.c.writes != writes || revision(r.c.template()) != "v3" {
			t.Fatalf("%s: %v, %d writes", name, err, r.c.writes-writes)
		}
		// It said why, in lines no longer for what the record holds, and went on to ask the TSA, which is how it
		// comes by a policy then.
		if !strings.Contains(log.String(), "no confirmed policy to go back to") || !strings.Contains(log.String(), c.why) || r.asked.Load() == asked || log.Len() > 4<<10 {
			t.Fatalf("%s: the TSA asked %d times, %d bytes of log: %.2000s", name, r.asked.Load()-asked, log.Len(), log.String())
		}
	}
}

// A policy of which the template would not leave room for a record, its own or that of the policy before it, is
// not loaded: confirmed, it could never be written again, and the TSA never asked again. The loader keeps the
// policy it has, keeps asking, and loads the next one that fits. A bundle address of 60 KiB is enough for that.
func TestAPolicyWhoseTemplateWouldNotFitIsNotLoaded(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	large := *policy(t, "v3", "")
	large.Bundle = "registry/" + strings.Repeat("b", 60<<10) + "@sha256:v3"
	if record := len(large.Bundle) + len(large.Rego); record > maxConfirmed {
		t.Fatalf("the policy is refused for its record already: %d bytes", record)
	}
	r.source = &large
	for pass := int32(1); pass <= 3; pass++ {
		asked := r.asked.Load()
		if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "too large to load") || !strings.Contains(err.Error(), "bytes of annotations beside the record") {
			t.Fatalf("pass %d with a policy of which the template would not fit: %v", pass, err)
		}
		if revision(r.c.template()) != "v2" || r.asked.Load() != asked+1 {
			t.Fatalf("pass %d: template of %q, the TSA asked %d times", pass, revision(r.c.template()), r.asked.Load()-asked)
		}
	}
	r.source = policy(t, "v4", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v4" || revision(r.c.template()) != "v4" {
		t.Fatalf("the next policy that fits: %v, loaded %q", err, r.Loaded())
	}
}

// A record that names the loader's policy and is whole, of which the API server would refuse the template for its
// size at every pass: the loader does not go back to it, and loads what the TSA has active. A record with a bundle
// address as long as the loader itself would take is gone back to.
func TestANewLoaderDoesNotGoBackToARecordTooLargeToWriteBack(t *testing.T) {
	ctx := context.Background()
	r, anew, _ := stoppedHalfWay(t)
	r.c.annotate(func(a object) {
		a[ConfirmedAnnotation] = strings.Replace(a[ConfirmedAnnotation].(string), `"Bundle":"registry/b@sha256:v2"`, `"Bundle":"`+strings.Repeat("b", 140<<10)+`"`, 1)
	})
	if record := r.c.template()["metadata"].(object)["annotations"].(object)[ConfirmedAnnotation].(string); len(record) < 140<<10 {
		t.Fatalf("the record was not made larger: %d bytes", len(record))
	}
	var log strings.Builder
	r.Log = slog.New(slog.NewTextHandler(&log, nil))
	r.c.silent = ""
	l, asked := anew(), r.asked.Load()
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v3" || revision(r.c.template()) != "v3" || r.asked.Load() == asked {
		t.Fatalf("with a record the API refuses: %v, loaded %q, the TSA asked %d times", err, l.Loaded(), r.asked.Load()-asked)
	}
	if !strings.Contains(log.String(), "no confirmed policy to go back to") || !strings.Contains(log.String(), "the record is larger than the loader writes") {
		t.Fatalf("the loader did not say that it had nothing to go back to: %.2000s", log.String())
	}
	// The record is the loaded policy's now, and the next pass has nothing to warn of.
	record := r.c.template()["metadata"].(object)["annotations"].(object)[ConfirmedAnnotation].(string)
	log.Reset()
	if err := l.Sync(ctx); err != nil || !strings.Contains(record, `"Revision":"v3"`) || len(record) > 100<<10 || strings.Contains(log.String(), "level=WARN") {
		t.Fatalf("the next pass: %v, a record of %d bytes, log: %s", err, len(record), log.String())
	}

	// A bundle address of 50 KiB leaves room for a record, and for the record of the policy that replaces it.
	r, anew, _ = stoppedHalfWay(t)
	r.c.annotate(func(a object) {
		a[ConfirmedAnnotation] = strings.Replace(a[ConfirmedAnnotation].(string), `"Bundle":"registry/b@sha256:v2"`, `"Bundle":"`+strings.Repeat("b", 50<<10)+`"`, 1)
	})
	active := r.source
	r.source = nil
	l = anew()
	if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service") || revision(r.c.template()) != "v2" {
		t.Fatalf("with a large record that can be written back: %v, template of %q", err, revision(r.c.template()))
	}
	if n := annotationBytes(r.c.template()); n < 50<<10 || n > maxAnnotations-maxConfirmed {
		t.Fatalf("the template written back takes %d bytes of annotations beside the record", n)
	}
	// And the TSA's policy takes its place once the TSA answers and Gatekeeper reports.
	r.source, r.c.silent = active, ""
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v3" || revision(r.c.template()) != "v3" {
		t.Fatalf("the TSA back after a large record: %v, loaded %q", err, l.Loaded())
	}
}

// The last confirmed policy is put back before the TSA is asked anything: a TSA that takes its time to answer, or
// to fail, does not keep an unconfirmed policy in force meanwhile.
func TestANewLoaderGivesBackTheLastConfirmedPolicyBeforeItAsksTheTSA(t *testing.T) {
	ctx := context.Background()
	r, anew, givenBack := stoppedHalfWay(t)
	r.hang = make(chan struct{})
	answer := sync.OnceFunc(func() { close(r.hang) })
	t.Cleanup(answer)
	l, done, before := anew(), make(chan error, 1), r.asked.Load()
	go func() { done <- l.Sync(ctx) }()
	for end := time.Now().Add(5 * time.Second); r.asked.Load() == before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the TSA was never asked")
		}
	}
	// The TSA has the request and has not answered it: v2 is back already.
	givenBack("while the TSA has not answered")
	select {
	case err := <-done:
		t.Fatalf("the loader did not wait for the TSA: %v", err)
	default:
	}
	// It answers at last, with the policy nobody confirmed, and Gatekeeper reports it now: it is loaded.
	r.c.silent = ""
	answer()
	if err := <-done; err != nil || l.Loaded() != "v3" {
		t.Fatalf("once the TSA answered: %v, loaded %q", err, l.Loaded())
	}

	// A TSA nobody can reach: the same, and the loader says why it loaded nothing.
	r, anew, givenBack = stoppedHalfWay(t)
	l = anew()
	l.Source = "http://127.0.0.1:1" + coords.SourcePath()
	if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service did not answer") || l.Loaded() != "" {
		t.Fatalf("a TSA nobody can reach: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with a TSA nobody can reach")
}

// A loader started anew asks the TSA nothing until the last confirmed policy is written back: while the API takes
// no write of it, or not all of it, the TSA waits, and the write is tried again at the next pass.
func TestANewLoaderAsksTheTSAOnlyOnceTheLastConfirmedPolicyIsWrittenBack(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		fault func(*cluster)
		lasts bool // until it is taken away, so the next pass fails the same way
	}{
		"no write taken":           {func(c *cluster) { c.readOnly = true }, true},
		"the constraint not taken": {func(c *cluster) { c.noKind = 1 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, anew, givenBack := stoppedHalfWay(t)
			l, asked := anew(), r.asked.Load()
			r.c.change(c.fault)
			passes := 1
			if c.lasts {
				passes = 2
			}
			for pass := 1; pass <= passes; pass++ {
				if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the last confirmed policy is not written back") || r.asked.Load() != asked {
					t.Fatalf("pass %d with the write refused: %v, the TSA asked %d times", pass, err, r.asked.Load()-asked)
				}
			}
			if c.lasts && revision(r.c.template()) != "v3" {
				t.Fatalf("with no write taken the template in force is of %q", revision(r.c.template()))
			}
			// The write is taken: the policy is back, and only now is the TSA asked. It does not answer.
			r.c.change(func(c *cluster) { c.readOnly, c.noKind = false, 0 })
			r.source = nil
			if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service") || r.asked.Load() == asked {
				t.Fatalf("once the write was taken: %v, the TSA asked %d times", err, r.asked.Load()-asked)
			}
			givenBack("once the write was taken")
		})
	}
}

// So with the loader that was running: when what it went back to could not be written, it writes that with
// success before it asks the TSA again.
func TestTheLoaderAsksTheTSAAgainOnlyOnceWhatItWentBackToIsWritten(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	confirmed, _ := json.Marshal(r.c.template()["spec"])
	// v3 is written and never confirmed, and from then on the API takes no write: v2 cannot be put back.
	r.c.silent, r.source = "v3", policy(t, "v3", "")
	r.c.stopOn, r.c.stop = "v3", func() { r.c.readOnly = true }
	if err := r.Sync(ctx); err == nil || revision(r.c.template()) != "v3" {
		t.Fatalf("a policy never confirmed that could not be taken back: %v, template of %q", err, revision(r.c.template()))
	}
	asked := r.asked.Load()
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the last confirmed policy is not written back") || r.asked.Load() != asked {
		t.Fatalf("the next pass with the write refused: %v, the TSA asked %d times", err, r.asked.Load()-asked)
	}
	r.c.change(func(c *cluster) { c.readOnly = false })
	err := r.Sync(ctx)
	if now, _ := json.Marshal(r.c.template()["spec"]); err == nil || string(now) != string(confirmed) || revision(r.c.template()) != "v2" || r.asked.Load() == asked {
		t.Fatalf("once the write was taken: %v, template of %q, the TSA asked %d times", err, revision(r.c.template()), r.asked.Load()-asked)
	}
}

func TestANewLoaderGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx := context.Background()
	r, anew, givenBack := stoppedHalfWay(t)
	// Not knowing what was confirmed, a loader writes nothing.
	l, writes := anew(), r.c.writes
	r.c.down = true
	if err := l.Sync(ctx); err == nil || r.c.writes != writes {
		t.Fatalf("without the API: %v, %d writes", err, r.c.writes-writes)
	}
	r.c.down = false
	if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v3: not confirmed in force") || l.Loaded() != "" {
		t.Fatalf("a new loader on a policy never confirmed: %v, loaded %q", err, l.Loaded())
	}
	givenBack("after a new loader")
	// So it does when the TSA has a policy the loader itself can make no template of.
	for extra, reason := range map[string]string{"other := data.inventory": "data.bundle and data.config", "# " + strings.Repeat("x", 250<<10): "too large"} {
		r.c.byHand(templatePath, object{"targets": []any{}})
		r.source = policy(t, "v4", "\n"+extra+"\n")
		if err := anew().Sync(ctx); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("a policy that is refused for %q: %v", reason, err)
		}
		givenBack("with a policy no template can be made of")
	}
	l = anew()
	r.source = policy(t, "v2", "")
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v2" {
		t.Fatalf("a new loader on the confirmed policy: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with the confirmed policy declared")
	// What the cluster says was confirmed is only what to go back to: the policy loaded is the TSA's.
	r.c.annotate(func(a object) {
		a[ConfirmedAnnotation] = strings.ReplaceAll(a[ConfirmedAnnotation].(string), "ADM-PRIVILEGED", "ADM-OTHER")
	})
	l = anew()
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v2" {
		t.Fatalf("a new loader on an altered record: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with an altered record")
	if s, _ := r.c.template()["metadata"].(object)["annotations"].(object)[ConfirmedAnnotation].(string); strings.Contains(s, "ADM-OTHER") || !strings.Contains(s, "ADM-PRIVILEGED") {
		t.Fatal("the altered record was kept")
	}
}

// The template carries the last confirmed policy in an annotation, and the API server takes only so much in
// them: a policy that does not fit is refused before anything is written, and the one in force stays.
func TestAPolicyTooLargeToKeepIsNotLoaded(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	large := func(revision string) *tsabundle.Source {
		return policy(t, revision, "\n# "+strings.Repeat("x", 250<<10)+"\n")
	}
	r.source = large("v1")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "too large") || r.Loaded() != "" || r.c.writes != 0 {
		t.Fatalf("a large first policy: %v, loaded %q, %d writes", err, r.Loaded(), r.c.writes)
	}
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v2" {
		t.Fatalf("the next policy: %v, loaded %q", err, r.Loaded())
	}
	r.source = large("v3")
	r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "too large") || r.Loaded() != "" || revision(r.c.template()) != "v2" {
		t.Fatalf("a large policy after it: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
	if got := r.c.object(constraintPath)["spec"].(object)["enforcementAction"]; got != "deny" {
		t.Fatalf("the constraint was left at %v", got)
	}
}

// No answer is not a refusal: the bundle is tried again at the next poll.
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
			if revisionNow == "v2" && (err == nil || strings.Contains(err.Error(), "refused") || r.Loaded() != "" || revision(r.c.template()) != "v1") {
				t.Errorf("%s: %v, loaded %q, template of %q", name, err, r.Loaded(), revision(r.c.template()))
			}
			trouble(r, false)
			if err := r.Sync(ctx); err != nil || r.Loaded() != revisionNow {
				t.Errorf("%s, then well again: %v, loaded %q", name, err, r.Loaded())
			}
		}
	}
}

// While Gatekeeper has not answered on a new policy, the loader is not ready on the one before and goes
// on taking back what others change of it.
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
	select {
	case err := <-done:
		t.Fatalf("the wait was already over: %v", err)
	default:
	}
	if err := <-done; err == nil || revision(r.c.template()) != "v1" {
		t.Fatalf("without an answer: %v, template of %q", err, revision(r.c.template()))
	}
}

// The kind of the constraint exists only a moment after its template, and the first load waits for it.
func TestLoaderWaitsForTheConstraintsKind(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	var log strings.Builder
	r.Log = slog.New(slog.NewTextHandler(&log, nil))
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

func TestLoaderRefusesAPolicyItCannotGive(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	for name, change := range map[string]func(*tsabundle.Source){
		"other data":       func(s *tsabundle.Source) { s.Rego += "\nx := data.inventory\n" },
		"no policy":        func(s *tsabundle.Source) { s.Rego = "" },
		"no bundle":        func(s *tsabundle.Source) { s.Bundle = "" },
		"a name with dots": func(s *tsabundle.Source) { s.Name = "a.b" },
		"a candidate's":    func(s *tsabundle.Source) { s.Name = "admissioncandidate" },
	} {
		r.source = policy(t, "v1", "")
		change(r.source)
		if err := r.Sync(ctx); err == nil || r.c.writes != 0 || r.Loaded() != "" {
			t.Errorf("%s: %v, %d writes", name, err, r.c.writes)
		}
	}
	r.source = policy(t, "v1", "")
	r.API.Token = func() (string, error) { return "other", nil }
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "401: Unauthorized") {
		t.Errorf("refused by the API: %v", err)
	}
}
