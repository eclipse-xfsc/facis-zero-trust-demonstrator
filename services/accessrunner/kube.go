package accessrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Kube calls the Kubernetes API as the runner's ServiceAccount, read from its token file on every
// call (the kubelet rotates it).
type Kube struct {
	API       string // https://kubernetes.default.svc
	TokenFile string
	HTTP      *http.Client
	Namespace string // the runner's own namespace, where its revocation list is
}

// dnsLabel is a Kubernetes namespace, deployment, pod or container name.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

func (k *Kube) send(ctx context.Context, method, path, contentType string, body []byte) (*http.Response, error) {
	token, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return nil, errors.New("runner credential unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(k.API, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return k.HTTP.Do(req)
}

func (k *Kube) do(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	resp, err := k.send(ctx, method, path, contentType, body)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

// Revoked reports whether id is on the revocation list, the ConfigMap ztd-access-revocations
// (key "revoked", one grant id per line), read now through the API.
func (k *Kube) Revoked(ctx context.Context, id string) (bool, error) {
	status, raw, err := k.do(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(k.Namespace)+"/configmaps/ztd-access-revocations", "", nil)
	if err != nil || status != http.StatusOK {
		return false, errors.New("revocation list unavailable")
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(raw, &cm) != nil {
		return false, errors.New("revocation list unreadable")
	}
	list, ok := cm.Data["revoked"]
	if !ok {
		return false, errors.New("revocation list has no revoked key")
	}
	revoked := false
	for _, line := range strings.Split(list, "\n") {
		switch {
		case line == "":
		case !GrantID.MatchString(line):
			return false, errors.New("revocation list holds a line that is not a grant id")
		case line == id:
			revoked = true
		}
	}
	return revoked, nil
}

// Restart sets the restart annotation of the deployment's pod template and nothing else.
func (k *Kube) Restart(ctx context.Context, namespace, deployment string, at time.Time) error {
	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{RestartAnnotation: at.UTC().Format(time.RFC3339)}}}}})
	status, _, err := k.do(ctx, http.MethodPatch, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", namespace, deployment),
		"application/strategic-merge-patch+json", patch)
	if err != nil || status != http.StatusOK {
		return fmt.Errorf("restart: status %d", status)
	}
	return nil
}

// Logs returns the last lines of a container's log.
func (k *Kube) Logs(ctx context.Context, namespace, pod, container string, lines int) (string, error) {
	q := url.Values{"tailLines": {fmt.Sprint(lines)}}
	if container != "" {
		q.Set("container", container)
	}
	status, raw, err := k.do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?%s", namespace, pod, q.Encode()), "", nil)
	if err != nil || status != http.StatusOK {
		return "", fmt.Errorf("logs: status %d", status)
	}
	return string(raw), nil
}

// Cluster administration has no standing holder: for each approved grant the runner creates a
// ServiceAccount of its own namespace, binds it to cluster-admin and issues a token for it; Sweep
// deletes the binding and the ServiceAccount once the grant ends or is revoked, which invalidates
// every token issued for it. Kubernetes issues no token shorter than ten minutes, so the token's own
// expiry is the grant's end or ten minutes, whichever is later: the sweep is what ends it on time.
const (
	adminLabel       = "ztd.facis.io/admin-grant"
	adminGrantID     = "ztd.facis.io/grant-id"
	adminNotAfter    = "ztd.facis.io/not-after"
	minTokenSeconds  = 600
	SweepEverySecond = 5
)

// AdminCredential is what cluster-admin-credential returns: a bearer token for the API server.
type AdminCredential struct {
	ServiceAccount string `json:"service_account"`
	Token          string `json:"token"`
	NotAfter       int64  `json:"not_after"`
}

func adminName(grantID string) string {
	sum := sha256.Sum256([]byte(grantID))
	return "ztd-admin-" + hex.EncodeToString(sum[:10])
}

func (k *Kube) create(ctx context.Context, path string, obj any) ([]byte, error) {
	body, _ := json.Marshal(obj)
	status, raw, err := k.do(ctx, http.MethodPost, path, "application/json", body)
	if err != nil || (status != http.StatusCreated && status != http.StatusOK && status != http.StatusConflict) {
		return nil, fmt.Errorf("create %s: status %d", path, status)
	}
	return raw, nil
}

type object struct {
	Metadata struct {
		Name        string            `json:"name"`
		UID         string            `json:"uid"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	RoleRef  struct{ Name string }                    `json:"roleRef"`
	Subjects []struct{ Kind, Name, Namespace string } `json:"subjects"`
}

// owned reports whether o is the runner's object for this grant, with this end.
func (o object) owned(grantID string, notAfter int64) bool {
	m := o.Metadata
	return m.Name == adminName(grantID) && m.Labels[adminLabel] == "true" && m.Annotations[adminGrantID] == grantID &&
		m.Annotations[adminNotAfter] == fmt.Sprint(notAfter)
}

// IssueAdmin creates the grant's ServiceAccount and cluster-admin binding, or finds them already
// made for the same grant (an object of the same name made otherwise refuses), and returns a token
// for the ServiceAccount.
func (k *Kube) IssueAdmin(ctx context.Context, grantID string, notAfter, now time.Time) (AdminCredential, error) {
	name := adminName(grantID)
	ns := url.PathEscape(k.Namespace)
	meta := map[string]any{"name": name, "labels": map[string]string{adminLabel: "true"},
		"annotations": map[string]string{adminGrantID: grantID, adminNotAfter: fmt.Sprint(notAfter.Unix())}}
	saPath, crbPath := "/api/v1/namespaces/"+ns+"/serviceaccounts", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	for _, c := range []struct {
		path string
		obj  map[string]any
	}{
		{saPath, map[string]any{"metadata": meta}},
		{crbPath, map[string]any{"metadata": meta,
			"roleRef":  map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []map[string]string{{"kind": "ServiceAccount", "name": name, "namespace": k.Namespace}}}},
	} {
		if _, err := k.create(ctx, c.path, c.obj); err != nil {
			return AdminCredential{}, err
		}
		status, raw, err := k.do(ctx, http.MethodGet, c.path+"/"+name, "", nil)
		var got object
		if err != nil || status != http.StatusOK || json.Unmarshal(raw, &got) != nil || !got.owned(grantID, notAfter.Unix()) {
			return AdminCredential{}, errors.New("an administrator object of this name is not this grant's")
		}
		if c.path == crbPath && (got.RoleRef.Name != "cluster-admin" || len(got.Subjects) != 1 || got.Subjects[0].Kind != "ServiceAccount" ||
			got.Subjects[0].Name != name || got.Subjects[0].Namespace != k.Namespace) {
			return AdminCredential{}, errors.New("the binding of this name is not this grant's")
		}
	}
	seconds := max(int64(notAfter.Sub(now).Seconds())+1, minTokenSeconds)
	raw, err := k.create(ctx, saPath+"/"+name+"/token",
		map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": map[string]any{"expirationSeconds": seconds}})
	var tr struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err != nil || json.Unmarshal(raw, &tr) != nil || tr.Status.Token == "" {
		return AdminCredential{}, errors.New("token request failed")
	}
	return AdminCredential{ServiceAccount: k.Namespace + "/" + name, Token: tr.Status.Token, NotAfter: notAfter.Unix()}, nil
}

// Sweep deletes every labelled ServiceAccount (in the runner's namespace) and ClusterRoleBinding of a
// cluster-admin grant that has ended or is revoked, or whose state it cannot read: it fails closed.
// Each object is decided on its own, so a binding whose ServiceAccount is gone is still found. It
// returns the grant ids it ended and the first error, after trying every object.
func (k *Kube) Sweep(ctx context.Context, now time.Time) ([]string, error) {
	ns := url.PathEscape(k.Namespace)
	selector := "?labelSelector=" + url.QueryEscape(adminLabel+"=true")
	var ended []string
	var first error
	fail := func(err error) {
		if first == nil {
			first = err
		}
	}
	for _, path := range []string{"/api/v1/namespaces/" + ns + "/serviceaccounts", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"} {
		// In pages, so no list is cut at the response limit.
		var items []object
		for next := ""; ; {
			var page struct {
				Items    []object
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
			}
			// Decoded from the body as it comes: a page is not cut at do's response limit.
			resp, err := k.send(ctx, http.MethodGet, path+selector+"&limit=100&continue="+url.QueryEscape(next), "", nil)
			if err == nil {
				if resp.StatusCode != http.StatusOK {
					err = fmt.Errorf("status %d", resp.StatusCode)
				} else {
					err = json.NewDecoder(resp.Body).Decode(&page)
				}
				_ = resp.Body.Close()
			}
			if err != nil {
				fail(fmt.Errorf("sweep list: %v", err))
				break
			}
			items = append(items, page.Items...)
			if next = page.Metadata.Continue; next == "" {
				break
			}
		}
		for _, o := range items {
			id := o.Metadata.Annotations[adminGrantID]
			var notAfter int64
			_, scanErr := fmt.Sscan(o.Metadata.Annotations[adminNotAfter], &notAfter)
			revoked, revErr := k.Revoked(ctx, id)
			if scanErr == nil && revErr == nil && !revoked && now.Unix() < notAfter && o.owned(id, notAfter) {
				continue
			}
			// Only the runner's own names: a labelled object of another name is left, and reported. A
			// labelled ztd-admin- object whose state does not hold is deleted: the sweep fails closed.
			if !strings.HasPrefix(o.Metadata.Name, "ztd-admin-") {
				fail(fmt.Errorf("sweep: labelled object %s is not the runner's", o.Metadata.Name))
				continue
			}
			// Only the object listed: a replacement made since has another uid and is left (409).
			precondition, _ := json.Marshal(map[string]any{"preconditions": map[string]string{"uid": o.Metadata.UID}})
			if status, _, err := k.do(ctx, http.MethodDelete, path+"/"+o.Metadata.Name, "application/json", precondition); err != nil || (status != http.StatusOK && status != http.StatusNotFound) {
				fail(fmt.Errorf("sweep delete: status %d", status))
				continue
			}
			ended = append(ended, id)
		}
	}
	return ended, first
}
