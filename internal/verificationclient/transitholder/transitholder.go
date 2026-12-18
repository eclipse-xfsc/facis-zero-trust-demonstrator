// Package transitholder is a holder for the presentation hook whose key never enters the process:
// it presents one SD-JWT VC, read from a file, with a key-binding JWT signed by an OpenBao transit
// key, the organisational wallet's own (engine ocm/<tenant>, key wallet-<tenant>, ecdsa-p256 and
// not exportable). The credential must be bound (cnf) to that key's latest version, the key the
// wallet publishes in its DID document. Like the stand-in of fixtureholder it asks no one and keeps
// no history; what it changes is where the holder key is.
package transitholder

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/oid4vp"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
)

// Keys is what the holder asks of OpenBao: the key's latest version with that version's public key,
// in one read, and a signature by that version over a JWS signing input, as 64 bytes R||S.
// *transit.Client is one, for the mount it was built with; it refuses a key that is not a
// non-exportable ecdsa-p256 key.
type Keys interface {
	LatestPublicKey(ctx context.Context, name string) (transit.KeyVersion, *ecdsa.PublicKey, error)
	Sign(ctx context.Context, key transit.KeyVersion, signingInput []byte) ([]byte, error)
}

var _ Keys = (*transit.Client)(nil)

// Fixed-text errors; none repeats the credential, the key, a path, the request or what OpenBao
// answered. When the call's context ended while OpenBao was asked, the error also wraps the
// context's error, so a cancellation is told from a failure.
var (
	// ErrMaterial: the credential is unreadable or unusable, or it is not bound to the wallet key.
	ErrMaterial = errors.New("transitholder: credential not usable with the wallet key")
	// ErrKey: the wallet key could not be read, or it did not sign.
	ErrKey = errors.New("transitholder: wallet key not usable")
	// ErrNotAsked: the request asks for no credential this holder has.
	ErrNotAsked = errors.New("transitholder: request does not ask for the held credential")
)

// Holder reads its credential from a file and its key's public half from OpenBao at every
// presentation, as the token store reads its other credentials: a credential issued again is
// presented from the next acquisition on, and a rotation of the wallet key is seen at the next
// presentation (the credential must then be issued again for the new version). Safe for concurrent
// use: it keeps no state. The zero value presents nothing.
type Holder struct {
	CredentialFile string // the SD-JWT VC, with exactly the disclosures to reveal and a trailing tilde
	Key            string // the transit key's name in the mount Keys was built for
	Keys           Keys
	// Now is the instant the credential is checked at and the key binding is dated; nil means time.Now.
	Now func() time.Time
}

var _ verificationclient.Holder = Holder{}

// Present answers req with the credential and a key-binding JWT for req.Nonce and req.ClientID,
// signed in OpenBao. In order, and stopping at the first that fails: the credential is read and
// must be one a verifier could accept whatever the request (sdjwt.Inspect at now: well formed,
// within its validity, every disclosure its own, a trailing tilde and no key binding), else
// ErrMaterial; the request must ask for it (verificationclient.Asks), else ErrNotAsked; the
// presentation must fit the size a verifier reads, learned with a placeholder signature of the real
// length before OpenBao is asked anything, else ErrMaterial; the key's latest version and its public
// key are read, in one request, else ErrKey; the credential's cnf must be that public key, else
// ErrMaterial; and that same version signs, its signature checked against that public key before the
// presentation is returned, else ErrKey. The issuer's signature and the credential's
// revocation are the verifier's to judge.
func (h Holder) Present(ctx context.Context, req oid4vp.Request) (string, error) {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	at := now()
	credential, err := read(h.CredentialFile)
	if err != nil {
		return "", ErrMaterial
	}
	held, err := sdjwt.Inspect(credential, at)
	if err != nil {
		return "", ErrMaterial
	}
	bound, err := held.Holder.PublicKey()
	if err != nil {
		return "", ErrMaterial
	}
	if !verificationclient.Asks(req, held.VCT) {
		return "", ErrNotAsked
	}
	// The wallet's key signs only a presentation that can be sent: one that would not fit, or that
	// Bind refuses for this request, is known here, with nothing asked of OpenBao.
	placeholder := func(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil }
	if _, err := sdjwt.Bind(ctx, credential, placeholder, req.Nonce, req.ClientID, at); err != nil {
		return "", ErrMaterial
	}
	if h.Keys == nil {
		return "", ErrKey
	}
	version, pub, err := h.Keys.LatestPublicKey(ctx, h.Key)
	if err != nil || pub == nil {
		return "", ended(ctx, ErrKey)
	}
	if !bound.Equal(pub) {
		return "", ErrMaterial
	}
	unsigned := false // OpenBao did not sign, or signed with another key
	sign := func(ctx context.Context, in []byte) ([]byte, error) {
		sig, err := h.Keys.Sign(ctx, version, in)
		if err != nil || !verifies(pub, in, sig) {
			unsigned = true
			return nil, ErrKey
		}
		return sig, nil
	}
	vp, err := sdjwt.Bind(ctx, credential, sign, req.Nonce, req.ClientID, at)
	switch {
	case err == nil:
		return vp, nil
	case unsigned:
		return "", ended(ctx, ErrKey)
	default:
		// Bind refused the material: the credential leaves no room for the key binding.
		return "", ErrMaterial
	}
}

// read returns the credential file's content without surrounding whitespace, refusing a file past
// the size a verifier reads.
func read(path string) (string, error) {
	if path == "" {
		return "", ErrMaterial
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, sdjwt.MaxLength+1))
	if err != nil || len(raw) > sdjwt.MaxLength {
		return "", ErrMaterial
	}
	return strings.TrimSpace(string(raw)), nil
}

// verifies reports whether sig, 64 bytes R||S, is pub's ES256 signature over in: what OpenBao
// signed is checked against the public key the credential was checked against.
func verifies(pub *ecdsa.PublicKey, in, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256(in)
	return ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// ended adds the context's error to err when the call's context is over.
func ended(ctx context.Context, err error) error {
	if cause := ctx.Err(); cause != nil {
		return fmt.Errorf("%w: %w", err, cause)
	}
	return err
}
