package atlstest

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/peercache"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorgateway"
)

// Run the shipping gateway command for mutual mode and the diagnostic channel
// command for one-sided modes. Neither executable links the fixture's attester.
func packagedConnection(t *testing.T, binary, cmcd string, end, peer *Zone, mode atls.Mode, role string) (*tls.Conn, func()) {
	t.Helper()
	dir := t.TempDir()
	key, err := keyPEM(end.Cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	writeFile(t, keyPath, key)
	writeFile(t, certPath, certPEM(end.Cert.Certificate[0]))
	pc := peer.TLSConfig()
	pc.MinVersion = tls.VersionTLS13
	pc.ServerName = "localhost"
	pc.ClientAuth = tls.RequireAndVerifyClientCert
	// The external process cannot inherit a listener. Reserve an ephemeral
	// address for it and wait for its first successful TCP connection below.
	entry := loopback(t)
	address := entry.Addr().String()
	target := loopback(t)
	var args []string
	if mode == atls.ModeMutual {
		gatewayRole := "egress"
		if role == "listener" {
			gatewayRole = "ingress"
		}
		raw, err := json.Marshal(connectorgateway.Config{Role: gatewayRole, Listen: address, Target: target.Addr().String(),
			CA: end.PKI.CAFile, Key: keyPath, Certificate: certPath, Cmcd: cmcd, PeerIdentity: peer.Identity})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "gateway.json")
		writeFile(t, path, raw)
		args = []string{"--config", path}
	} else {
		args = []string{"server", "--listen", address}
		if role == "dialer" {
			args = []string{"client", "--connect", target.Addr().String()}
		}
		args = append(args, "--attestation-mode", mode.String(), "--cert", certPath, "--key", keyPath, "--ca", end.PKI.CAFile,
			"--cmcd", cmcd, "--peer-id", peer.Identity, "--record", filepath.Join(dir, "record.json"))
	}
	_ = entry.Close()
	cmd := exec.CommandContext(t.Context(), binary, args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	dial := func() net.Conn {
		until := time.Now().Add(5 * time.Second)
		for {
			raw, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
			if err == nil {
				return raw
			}
			if time.Now().After(until) {
				t.Fatalf("peer did not listen: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	accept := func() net.Conn {
		raw, err := target.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var wire *tls.Conn
	var local net.Conn
	if role == "listener" {
		wire = tls.Client(dial(), pc)
	} else {
		if mode == atls.ModeMutual {
			local = dial()
			t.Cleanup(func() { _ = local.Close() })
		}
		wire = tls.Server(accept(), pc)
	}
	t.Cleanup(func() { _ = wire.Close() })
	if err := wire.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := wire.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	return wire, func() {
		if mode != atls.ModeMutual {
			if _, err := fmt.Fprintln(wire, "heartbeat 1 0"); err != nil {
				t.Fatal(err)
			}
			if line, err := bufio.NewReader(wire).ReadString('\n'); err != nil || !strings.HasPrefix(line, "heartbeat 1 ") {
				t.Fatalf("peer heartbeat: %v", err)
			}
			return
		}
		if role == "listener" {
			local = accept()
			defer func() { _ = local.Close() }()
		}
		if _, err := wire.Write([]byte("!")); err != nil {
			t.Fatal(err)
		}
		if err := local.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(local, b[:]); err != nil || b[0] != '!' {
			t.Fatalf("gateway forwarding: %q, %v", b, err)
		}
	}
}

func loopback(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return ln
}

// Run the pinned standalone daemon with the cache on disk. Its only client
// before the measured handshake is the read-only PeerCache readiness check.
func startRequestDaemon(t *testing.T, binary string, end *Zone, id string, items map[string][]byte) string {
	t.Helper()
	entry := loopback(t)
	cfg := cmcdConfig{Config: *end.lib, LogLevel: "error"}
	cfg.Api = "grpc"
	cfg.CmcAddr = entry.Addr().String()
	cfg.PeerCache = filepath.Join(t.TempDir(), "cache")
	cache, err := peercache.Load(cfg.PeerCache)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Update(id, items); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cmcd.json")
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, raw)
	_ = entry.Close()
	cmd := exec.CommandContext(t.Context(), binary, "--config", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cfg.CmcAddr
}
