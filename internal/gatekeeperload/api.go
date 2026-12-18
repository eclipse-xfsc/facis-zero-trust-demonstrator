package gatekeeperload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// API is the little of the Kubernetes API the loader uses: one object read, and two ways to write one.
type API struct {
	Base  string
	HTTP  *http.Client
	Token func() (string, error)
}

const serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount/"

// InCluster is the API server of the cluster the pod runs in, with the pod's service account.
func InCluster() (*API, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	ca, err := os.ReadFile(serviceAccount + "ca.crt")
	roots := x509.NewCertPool()
	if err != nil || host == "" || port == "" || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("not in a pod with a service account token")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 5 * time.Second}
	return &API{Base: "https://" + net.JoinHostPort(host, port), HTTP: &http.Client{Timeout: 15 * time.Second, Transport: transport},
		// Read for every request: the kubelet replaces the token before it expires.
		Token: func() (string, error) { b, err := os.ReadFile(serviceAccount + "token"); return string(b), err }}, nil
}

// errNotFound: the object, or its kind, does not exist (yet).
var errNotFound = errors.New("not found")

func (a *API) do(ctx context.Context, method, kind, path string, body []byte) (object, error) {
	token, err := a.Token()
	if err != nil {
		return nil, errors.New("no service account token")
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Accept", "application/json")
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("the Kubernetes API did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	// Of a kind it does not know the API server answers in plain text, not with an object.
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	var out object
	if err != nil || json.Unmarshal(raw, &out) != nil {
		return nil, fmt.Errorf("the Kubernetes API answered %d without an object", resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("the Kubernetes API answered %d: %.300s", resp.StatusCode, fmt.Sprint(out["message"]))
	}
	return out, nil
}

// path of a cluster-scoped Gatekeeper object; the plural of both kinds is the lower-case kind, with an
// s for the template.
func path(o object) string {
	kind := strings.ToLower(o["kind"].(string))
	if kind == "constrainttemplate" {
		kind += "s"
	}
	return "/apis/" + o["apiVersion"].(string) + "/" + kind + "/" + o["metadata"].(object)["name"].(string)
}

const fieldManager = "?fieldManager=tsa-policy-loader"

func (a *API) get(ctx context.Context, o object) (object, error) {
	return a.do(ctx, http.MethodGet, "", path(o), nil)
}

// apply is a server-side apply as the loader: it creates the object, and takes back every field it names.
func (a *API) apply(ctx context.Context, o object) (object, error) {
	body, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	return a.do(ctx, http.MethodPatch, "application/apply-patch+yaml", path(o)+fieldManager+"&force=true", body)
}

// replaceSpec makes o's spec all there is in the object's spec.
func (a *API) replaceSpec(ctx context.Context, o object) (object, error) {
	body, err := json.Marshal([]object{{"op": "replace", "path": "/spec", "value": o["spec"]}})
	if err != nil {
		return nil, err
	}
	return a.do(ctx, http.MethodPatch, "application/json-patch+json", path(o)+fieldManager, body)
}
