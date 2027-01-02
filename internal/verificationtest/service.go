package verificationtest

import (
	"bytes"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectortest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/pgtest"
)

// Sidecar stands in for the client and server proxies of the mesh on the way to a verification
// service started by StartService: it sets the forwarded client certificate of the identity ID on
// every request.
type Sidecar struct{ ID string }

func (s Sidecar) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-Client-Cert", `By=spiffe://zone-a.test/ns/ztd-mgmt/sa/verification-service;Hash=00;Subject="";URI=`+s.ID)
	return http.DefaultTransport.RoundTrip(r)
}

// StartService builds and runs the deployable verification-service binary for the Kit's credential
// side: its own PostgreSQL database (pgtest), its outcome key in the OpenBao transit engine at
// baoAddr, the Kit's issuer keys, pinned trust list and status list. It signs outcomes as issuer and
// answers the one caller identity it is given (see Sidecar). It returns the service's base URL, the
// name of its outcome key, the trust-set entry of that key as the binary's trust-set command
// prints it, and a pool on the service's database. The service stops when the test ends.
func StartService(t *testing.T, kit *Kit, issuer, caller, baoAddr, baoToken string) (string, string, []byte, *pgxpool.Pool) {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	bin := filepath.Join(t.TempDir(), "verification-service")
	build := exec.Command("go", "build", "-o", bin, "./services/verification-service")
	build.Dir = filepath.Join(filepath.Dir(self), "..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the verification service: %s", out)
	}
	dsn := pgtest.DatabaseURL(t, "vs_e2e")
	key := "vs-e2e-" + connectortest.RandHex(6)
	api, ops := connectortest.FreeAddr(t), connectortest.FreeAddr(t)
	common := []string{"--openbao-url", baoAddr, "--openbao-token-file", connectortest.WriteFile(t, "vs-bao-token", baoToken+"\n"),
		"--signing-key", key, "--issuer", issuer}
	trustSet, err := exec.Command(bin, append([]string{"trust-set"}, common...)...).Output()
	if err != nil {
		t.Fatalf("trust-set: %v", err)
	}
	cmd := exec.Command(bin, append(append([]string{"serve"}, common...), "--addr", api, "--ops-addr", ops,
		"--public-url", "http://"+api, "--database-url", dsn, "--callers", caller,
		"--issuer-keys-file", kit.IssuerKeysFile, "--trust-list-file", kit.TrustListFile,
		"--accepted-vct", CredentialVCT, "--status-prefixes", kit.StatusPrefix)...)
	logs := &serviceLogs{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() })
	for i := 0; ; i++ {
		if resp, err := http.Get("http://" + ops + "/readyz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if i == 100 {
			t.Fatalf("verification service never ready:\n%s", logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("verification service records:\n%s", logs.String())
		}
	})
	return "http://" + api, key, trustSet, pool
}

// serviceLogs collects the service's output from its own goroutines.
type serviceLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *serviceLogs) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *serviceLogs) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
