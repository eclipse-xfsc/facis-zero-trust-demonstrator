package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// kubeClient is the two calls the Job makes to the API server with its own service account: read
// the one Secret and merge-patch its data. The Secret exists beforehand (the chart creates it
// empty), so the Role grants get and patch on that name only and never create.
//
// ponytail: a first-party client instead of client-go, as cmd/policypuller does.
type kubeClient struct {
	base  string
	token string
	http  *http.Client
}

const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

func inClusterKube() (*kubeClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not in a cluster: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set")
	}
	token, err := os.ReadFile(serviceAccountDir + "/token")
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(serviceAccountDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the service account's ca.crt holds no certificate")
	}
	return &kubeClient{
		base:  "https://" + host + ":" + port,
		token: strings.TrimSpace(string(token)),
		http: &http.Client{Timeout: 30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
	}, nil
}

// kubeSecret is a secretStore on one named Secret.
type kubeSecret struct {
	kube            *kubeClient
	namespace, name string
}

func (s kubeSecret) path() string {
	return "/api/v1/namespaces/" + url.PathEscape(s.namespace) + "/secrets/" + url.PathEscape(s.name)
}

func (s kubeSecret) read(ctx context.Context) (map[string][]byte, string, error) {
	raw, err := s.kube.do(ctx, http.MethodGet, s.path(), "", nil)
	if err != nil {
		return nil, "", err
	}
	var secret struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Data map[string][]byte `json:"data"`
	}
	if err := json.Unmarshal(raw, &secret); err != nil {
		return nil, "", errors.New("the Secret is not readable JSON")
	}
	if secret.Metadata.ResourceVersion == "" {
		return nil, "", errors.New("the Secret has no resourceVersion")
	}
	return secret.Data, secret.Metadata.ResourceVersion, nil
}

// write merge-patches the data with the resourceVersion read as a precondition: the API server
// refuses the patch (409 Conflict) when the Secret changed since, and nothing is written.
func (s kubeSecret) write(ctx context.Context, version string, data map[string][]byte) error {
	if version == "" {
		return errors.New("no resourceVersion to write against")
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]string{"resourceVersion": version}, "data": data})
	if err != nil {
		return err
	}
	_, err = s.kube.do(ctx, http.MethodPatch, s.path(), "application/merge-patch+json", patch)
	return err
}

const maxResponse = 1 << 20

// do never includes a request or response body in its errors: the Secret carries the credential.
func (k *kubeClient) do(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := k.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if method == http.MethodPatch && resp.StatusCode/100 == 2 {
		return nil, nil // written: an answer cut short does not undo it
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxResponse {
		return nil, errors.New("API response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	return out, nil
}
