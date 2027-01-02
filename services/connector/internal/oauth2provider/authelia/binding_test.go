package authelia

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/dpoptest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/oauth2provider"
)

const boundCaller = "spiffe://td/ns/ztd-data/sa/ztd-participant"

// registeredToken registers a client with metadata through the registration endpoint and returns its
// id and the claims of a signed token it then obtains with client_credentials, with extra form members.
func registeredToken(t *testing.T, h *harness, metadata map[string]any, extra ...string) (string, map[string]json.RawMessage) {
	t.Helper()
	registered := h.registerWith(seedRegistrar(t, h), metadata)
	if registered.status != http.StatusCreated {
		t.Fatalf("registration: status %d, body %v", registered.status, registered.body)
	}
	clientID, secret := registered.str("client_id"), registered.str("client_secret")
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {resourceScope}, "audience": {h.defaultAudience}}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Add(extra[i], extra[i+1])
	}
	issued := h.tokenWithSecret(clientID, secret, h.tokenProof(dpoptest.NewKey(t)), form)
	if issued.status != http.StatusOK {
		t.Fatalf("token: status %d body %v", issued.status, issued.body)
	}
	parts := strings.Split(issued.str("access_token"), ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want a compact JWS", len(parts))
	}
	var claims map[string]json.RawMessage
	decodePart(t, parts[1], &claims)
	return clientID, claims
}

// A client registered with spiffe_id keeps it in its stored metadata and in the registration answer,
// and every token it obtains carries it.
func TestBinding_RegisteredSPIFFEIDReachesTheToken(t *testing.T) {
	h := signedHarness(t, newTestSigner(t))
	metadata := participantMetadata()
	metadata[oauth2provider.SPIFFEIDMember] = boundCaller
	clientID, claims := registeredToken(t, h, metadata)

	if got := string(claims[oauth2provider.SPIFFEIDMember]); got != `"`+boundCaller+`"` {
		t.Errorf("token claim spiffe_id = %s, want %q", got, boundCaller)
	}
	stored, err := h.stores.Clients.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(stored.Metadata, &members); err != nil {
		t.Fatal(err)
	}
	if members[oauth2provider.SPIFFEIDMember] != boundCaller {
		t.Errorf("stored metadata %s does not carry spiffe_id %q", stored.Metadata, boundCaller)
	}
}

// A client registered without spiffe_id gets tokens without the claim, as before.
func TestBinding_UnboundClientGetsNoClaim(t *testing.T) {
	h := signedHarness(t, newTestSigner(t))
	clientID, claims := registeredToken(t, h, participantMetadata())
	if raw, present := claims[oauth2provider.SPIFFEIDMember]; present {
		t.Errorf("token of an unbound client carries spiffe_id %s", raw)
	}
	stored, err := h.stores.Clients.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.Metadata), oauth2provider.SPIFFEIDMember) {
		t.Errorf("stored metadata of an unbound client names spiffe_id: %s", stored.Metadata)
	}
}

// A seeded (provisioned) client is never bound, whatever its scopes: its token has no claim.
func TestBinding_ProvisionedClientGetsNoClaim(t *testing.T) {
	h := signedHarness(t, newTestSigner(t))
	parts := strings.Split(h.issueSigned(dpoptest.NewKey(t)), ".")
	var claims map[string]json.RawMessage
	decodePart(t, parts[1], &claims)
	if raw, present := claims[oauth2provider.SPIFFEIDMember]; present {
		t.Errorf("token of a provisioned client carries spiffe_id %s", raw)
	}
}

// The binding comes from the stored client only: a spiffe_id in the token request changes nothing.
func TestBinding_TokenRequestCannotSetTheBinding(t *testing.T) {
	const other = "spiffe://td/ns/ztd-data/sa/ztd-elsewhere"
	h := signedHarness(t, newTestSigner(t))
	bound := participantMetadata()
	bound[oauth2provider.SPIFFEIDMember] = boundCaller
	if _, claims := registeredToken(t, h, bound, oauth2provider.SPIFFEIDMember, other); string(claims[oauth2provider.SPIFFEIDMember]) != `"`+boundCaller+`"` {
		t.Errorf("bound client's claim = %s, want %q", claims[oauth2provider.SPIFFEIDMember], boundCaller)
	}
	h = signedHarness(t, newTestSigner(t)) // registeredToken seeds its registrar once per database
	if _, claims := registeredToken(t, h, participantMetadata(), oauth2provider.SPIFFEIDMember, other); claims[oauth2provider.SPIFFEIDMember] != nil {
		t.Errorf("unbound client's token carries spiffe_id %s", claims[oauth2provider.SPIFFEIDMember])
	}
}
