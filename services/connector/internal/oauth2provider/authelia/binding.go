package authelia

import (
	"authelia.com/provider/oauth2"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/oauth2provider"
)

// spiffeIDOf is the mesh identity a client is bound to (oauth2provider.SPIFFEIDMember), or "" for a
// client registered without one and for a provisioned client. The library keeps a metadata member it
// does not know in ClientRegistrationMetadata.Extra and DefaultRegisteredClient.Extra and copies it
// both ways, so the member registered is the member stored and read back here; the registration
// gate admits no other unknown member.
func spiffeIDOf(client oauth2.Client) string {
	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	if !ok {
		return ""
	}
	id, _ := registered.Extra[oauth2provider.SPIFFEIDMember].(string)
	return id
}
