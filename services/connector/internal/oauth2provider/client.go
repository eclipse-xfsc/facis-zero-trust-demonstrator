package oauth2provider

import "encoding/json"

// SPIFFEIDMember is the client metadata member, and the access token claim, naming the mesh identity
// a client is for: the registrar declares it at registration, every token of that client carries
// it, and the guard refuses the token from any other caller. A client registered without it gets
// tokens without the claim.
const SPIFFEIDMember = "spiffe_id"

// Client is a registered OAuth 2.0 client as the connector persists it.
type Client struct {
	ID string

	// SecretHash is the bcrypt hash of the client secret. The plaintext is
	// never stored.
	SecretHash []byte

	GrantTypes []string
	Scopes     []string
	Audience   []string

	// DPoPBound is the dpop_bound_access_tokens client metadata value.
	DPoPBound bool

	// Metadata is the RFC 7591 client metadata document of a dynamically
	// registered client. It is nil for clients provisioned by other means.
	Metadata json.RawMessage
}
