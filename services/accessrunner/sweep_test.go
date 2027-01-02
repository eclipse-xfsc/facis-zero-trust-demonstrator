package accessrunner

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The sweep ends a cluster-admin grant's binding and ServiceAccount once the grant has ended, is
// revoked, or its state cannot be read, and keeps the others.
func TestSweepEndsAdminGrants(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	sa := func(id, notAfter string) string {
		return fmt.Sprintf(`{"metadata":{"name":%q,"labels":{%q:"true"},"annotations":{%q:%q,%q:%q}}}`, adminName(id), adminLabel, adminGrantID, id, adminNotAfter, notAfter)
	}
	live := fmt.Sprint(now.Unix() + 60)
	accounts := strings.Join([]string{sa("ended", fmt.Sprint(now.Unix())), sa("revoked", live), sa("garbled", "soon")}, ",")
	// A binding whose ServiceAccount is gone, and a labelled binding the runner did not name.
	bindings := strings.Join([]string{sa("live", live), sa("orphan", fmt.Sprint(now.Unix()-1)),
		fmt.Sprintf(`{"metadata":{"name":"someone-else","labels":{%q:"true"}}}`, adminLabel)}, ",")
	var mu sync.Mutex
	var deleted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/configmaps/ztd-access-revocations"):
			_, _ = io.WriteString(w, `{"data":{"revoked":"revoked"}}`)
		case r.Method == http.MethodGet && r.URL.Query().Get("labelSelector") != adminLabel+"=true":
			t.Errorf("selector %q", r.URL.Query().Get("labelSelector"))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/serviceaccounts") && r.URL.Query().Get("continue") == "":
			// The first page holds the live grant only; the rest follow on the next page.
			// It is also larger than do's 1 MiB response limit.
			_, _ = io.WriteString(w, `{"metadata":{"continue":"page-2","padding":"`+strings.Repeat("x", 2<<20)+`"},"items":[`+sa("live", live)+`]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/serviceaccounts"):
			if r.URL.Query().Get("continue") != "page-2" {
				t.Errorf("continue %q", r.URL.Query().Get("continue"))
			}
			_, _ = io.WriteString(w, `{"items":[`+accounts+`]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/clusterrolebindings"):
			_, _ = io.WriteString(w, `{"items":[`+bindings+`]}`)
		case r.Method == http.MethodDelete:
			mu.Lock()
			deleted = append(deleted, r.URL.Path)
			mu.Unlock()
			_, _ = io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte("sa-token"), 0o600)
	k := &Kube{API: server.URL, TokenFile: file, HTTP: server.Client(), Namespace: "ztd-access"}

	ended, err := k.Sweep(t.Context(), now)
	if err == nil || !strings.Contains(err.Error(), "someone-else") {
		t.Errorf("the binding the runner did not name was not reported: %v", err)
	}
	slices.Sort(ended)
	if !slices.Equal(ended, []string{"ended", "garbled", "orphan", "revoked"}) {
		t.Errorf("ended %v", ended)
	}
	if len(deleted) != 4 || !slices.Contains(deleted, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"+adminName("orphan")) {
		t.Errorf("deleted %v", deleted)
	}
	for _, path := range deleted {
		if strings.HasSuffix(path, adminName("live")) {
			t.Errorf("deleted a live grant's %s", path)
		}
	}
}

// cluster-admin-credential takes no parameters and only the cluster-admin role grants it.
func TestClusterAdminIsItsOwnRole(t *testing.T) {
	s := &Server{Plane: []string{"ztd-data"}}
	if s.check(OpClusterAdmin, params{}) != nil || s.check(OpClusterAdmin, params{Namespace: "ztd-data"}) == nil {
		t.Error("parameters of cluster-admin-credential")
	}
	for role, ops := range Roles {
		if slices.Contains(ops, OpClusterAdmin) != (role == "cluster-admin") {
			t.Errorf("role %s and cluster-admin-credential", role)
		}
	}
}

// An existing ServiceAccount of the grant's name that the runner did not make for this grant refuses
// the issue: no binding is made and no token requested.
func TestIssueAdminRefusesForeignObjects(t *testing.T) {
	var mu sync.Mutex
	var posts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			mu.Lock()
			posts = append(posts, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusConflict)
		case http.MethodGet:
			_, _ = fmt.Fprintf(w, `{"metadata":{"name":%q,"labels":{%q:"true"},"annotations":{%q:"another",%q:"1"}}}`, adminName("g-1"), adminLabel, adminGrantID, adminNotAfter)
		}
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte("sa-token"), 0o600)
	k := &Kube{API: server.URL, TokenFile: file, HTTP: server.Client(), Namespace: "ztd-access"}
	if _, err := k.IssueAdmin(t.Context(), "g-1", time.Unix(2000, 0), time.Unix(1000, 0)); err == nil {
		t.Fatal("issued over a foreign ServiceAccount")
	}
	if len(posts) != 1 {
		t.Errorf("posts %v", posts)
	}
}
