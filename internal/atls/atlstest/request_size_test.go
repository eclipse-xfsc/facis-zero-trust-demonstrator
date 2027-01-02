package atlstest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/attestedtls"
	"github.com/Fraunhofer-AISEC/cmc/grpcapi"
	"github.com/Fraunhofer-AISEC/cmc/prover"
	"github.com/Fraunhofer-AISEC/cmc/verifier"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
)

// Read each end's first request on its authenticated TLS connection. The observing
// peer answers precisely the advertised keys, so the denominator is the actual
// report returned on this connection, including zero in a report-free direction.
func TestFirstRequestSize(t *testing.T) {
	if os.Getenv("ZT29_CMCD") == "" {
		t.Log("attester=gRPC fixture")
	} else {
		t.Log("attester=standalone cmcd with persistent peer cache")
	}
	bin := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-tags", "nodefaults,grpc", "-ldflags=-s -w", "-o", bin+"/", "./cmd/connector-gateway", "./cmd/atls-probe")
	build.Dir = "../../.."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build packaged peers: %v\n%s", err, out)
	}
	for _, mode := range []atls.Mode{atls.ModeMutual, atls.ModeServer, atls.ModeClient} {
		for _, role := range []string{"dialer", "listener"} {
			t.Run(mode.String()+"/"+role, func(t *testing.T) {
				pki := NewPKI(t)
				end, observer := NewZone(t, pki, "zone-a"), NewZone(t, pki, "zone-b")
				for _, state := range []string{"cold", "warm", "64-stale"} {
					t.Run(state, func(t *testing.T) {
						cmcd, n := requestCache(t, end, observer, state)
						binary := "connector-gateway"
						if mode != atls.ModeMutual {
							binary = "atls-probe"
						}
						wire, finish := packagedConnection(t, filepath.Join(bin, binary), cmcd, end, observer, mode, role)
						checkFirstRequest(t, wire, end, observer, mode, role, n)
						finish()
					})
				}
			})
		}
	}
}

func requestCache(t *testing.T, end, peer *Zone, state string) (string, int) {
	t.Helper()
	id := fmt.Sprintf("%x", sha256.Sum256(peer.Cert.Certificate[0]))
	items := map[string][]byte{}
	if state != "cold" {
		items = peer.c.GetMetadata()
		if len(items) != 2 {
			t.Fatalf("fixture has %d current metadata items", len(items))
		}
	}
	if state == "64-stale" {
		for i := range 64 {
			stale := []byte(fmt.Sprintf("retired metadata %d", i))
			items[fmt.Sprintf("%x", sha256.Sum256(stale))] = stale
		}
	}
	addr := ""
	if binary := os.Getenv("ZT29_CMCD"); binary != "" {
		addr = startRequestDaemon(t, binary, end, id, items)
	} else {
		if err := end.c.PeerCache.Update(id, items); err != nil {
			t.Fatal(err)
		}
		addr = end.StartCmcd(t)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cache, err := grpcapi.NewCMCServiceClient(conn).PeerCache(ctx, &grpcapi.PeerCacheRequest{Version: grpcapi.GetVersion(), Peer: id}, grpc.WaitForReady(true))
	if err != nil {
		t.Fatal(err)
	}
	if len(cache.Cache) != len(items) {
		t.Fatalf("seeded %d cache entries, daemon returned %d", len(items), len(cache.Cache))
	}
	return addr, len(cache.Cache)
}

func checkFirstRequest(t *testing.T, wire *tls.Conn, end, peer *Zone, mode atls.Mode, role string, cacheKeys int) {
	t.Helper()
	// These are wire protocol values, independent of the wrapper's enum.
	wireMode := map[atls.Mode]int{atls.ModeMutual: 0, atls.ModeClient: 1, atls.ModeServer: 2}[mode]
	const version = "1.2.0"
	bare := []byte(fmt.Sprintf(`{"version":"1.2.0","attest":%d}`, wireMode))
	raw, err := attestedtls.Read(wire)
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Version string
		Attest  *int
		Cached  []string
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Version != version || req.Attest == nil || *req.Attest != wireMode {
		t.Fatalf("first request lacks the expected JSON version or mode (%v)", err)
	}
	if err := attestedtls.Write(bare, wire); err != nil {
		t.Fatal(err)
	}

	cs := wire.ConnectionState()
	binding, err := cs.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	nonce := func(leaf []byte) []byte {
		hash := sha256.New()
		hash.Write(binding)
		hash.Write(leaf)
		return hash.Sum(nil)
	}
	answerRequired := mode == atls.ModeMutual || (mode == atls.ModeServer && role == "dialer") || (mode == atls.ModeClient && role == "listener")
	ownRequired := mode == atls.ModeMutual || !answerRequired
	ser, err := ar.NewCborSerializer()
	if err != nil {
		t.Fatal(err)
	}
	var answer []byte
	if answerRequired {
		answer, err = prover.Generate(nonce(peer.Cert.Certificate[0]), req.Cached, peer.c.GetMetadata(), peer.c.Drivers, ser, peer.c.HashAlg)
		if err != nil {
			t.Fatal(err)
		}
	}
	type response struct {
		Version string `json:"version"`
		Report  []byte `json:"report,omitempty"`
	}
	payload, err := json.Marshal(response{version, answer})
	if err != nil {
		t.Fatal(err)
	}
	if err = attestedtls.Write(payload, wire); err != nil {
		t.Fatal(err)
	}
	data, err := attestedtls.Read(wire)
	if err != nil {
		t.Fatal(err)
	}
	var own response
	if err := json.Unmarshal(data, &own); err != nil || own.Version != version || (len(own.Report) > 0) != ownRequired {
		t.Fatalf("unexpected peer response (%d report bytes, %v)", len(own.Report), err)
	}
	if ownRequired {
		c := peer.c
		result := verifier.Verify(own.Report, nonce(end.Cert.Certificate[0]), nil, c.PolicyEngineSelect, c.PolicyOverwrite, c.RootCas, nil, "", "", c.UseOmsp)
		if result.Summary.Status != ar.StatusSuccess {
			t.Fatalf("peer report verdict: %s", result.Summary.Status)
		}
	}
	if err = attestedtls.Write([]byte(`{"version":"1.2.0","success":true}`), wire); err != nil {
		t.Fatal(err)
	}
	data, err = attestedtls.Read(wire)
	if err != nil {
		t.Fatal(err)
	}
	var complete struct {
		Version string
		Success bool
	}
	if err := json.Unmarshal(data, &complete); err != nil || complete.Version != version || !complete.Success {
		t.Fatalf("peer did not complete successfully (%v)", err)
	}

	extra := len(raw) - len(bare)
	t.Logf("cache_keys=%d request=%d additional=%d answering_report=%d handshake=success", cacheKeys, len(raw), extra, len(answer))
	if extra > len(answer) {
		t.Errorf("additional information %d exceeds report %d", extra, len(answer))
	}
	if extra != 0 {
		t.Errorf("want zero optional bytes, got %d", extra)
	}
	if answerRequired {
		var report ar.AttestationReport
		if err := ser.Unmarshal(answer, &report); err != nil {
			t.Fatal(err)
		}
		if len(report.Context.Metadata) != 2 || len(report.Context.Digests) != 2 {
			t.Errorf("answer carries %d of 2 metadata items", len(report.Context.Metadata))
		}
	}
}
