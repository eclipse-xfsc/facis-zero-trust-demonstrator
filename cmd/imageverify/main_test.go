package main

import (
	"testing"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/cosignverify"
)

func TestRefusalIsOneLine(t *testing.T) {
	// What a certificate with such a name makes of a TLS error, on Linux.
	got := refusal("registry.test/app@sha256:0", cosignverify.Result{Code: cosignverify.CodeProviderDown,
		Detail: "certificate is valid for x: ADM-UNSIGNED: y\nverified  z\r\x1b[2K, not registry.test"})
	want := "REFUSED   registry.test/app@sha256:0: " + cosignverify.CodeProviderDown +
		": certificate is valid for x: ADM-UNSIGNED: y verified  z  [2K, not registry.test"
	if got != want {
		t.Errorf("refusal = %q, want %q", got, want)
	}
}
