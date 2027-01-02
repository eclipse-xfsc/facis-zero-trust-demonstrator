package meshcaller

import (
	"strings"
	"testing"
)

func TestValidSPIFFEID(t *testing.T) {
	for _, s := range []string{
		"spiffe://td/ns/ztd-data/sa/ztd-participant",
		"spiffe://example.org/workload",
		"spiffe://a_b-c.d/A.b-C_d/x",
		"spiffe://td/" + strings.Repeat("a", maxSPIFFEID-len("spiffe://td/")),
	} {
		if !ValidSPIFFEID(s) {
			t.Errorf("ValidSPIFFEID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"",
		"spiffe://",
		"spiffe://td",
		"spiffe://td/",
		"spiffe:///ns/x",
		"SPIFFE://td/ns/x",
		"https://td/ns/x",
		"spiffe://TD/ns/x",
		"spiffe://td:8443/ns/x",
		"spiffe://user@td/ns/x",
		"spiffe://td/ns/x/",
		"spiffe://td/ns//x",
		"spiffe://td/ns/./x",
		"spiffe://td/ns/../x",
		"spiffe://td/ns/x?y=1",
		"spiffe://td/ns/x#y",
		"spiffe://td/ns/x y",
		"spiffe://td/ns/é",
		"spiffe://" + strings.Repeat("a", 256) + "/x",
		"spiffe://td/" + strings.Repeat("a", maxSPIFFEID),
	} {
		if ValidSPIFFEID(s) {
			t.Errorf("ValidSPIFFEID(%q) = true, want false", s)
		}
	}
}
