package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SVIDFreshness turns on the guard's check of the mesh credentials on every request (ZT-52): the
// caller's certificate as its own sidecar forwards it (X-Forwarded-Client-Cert, Cert) and this pod's
// own SVID, read from its sidecar's admin /certs. A request is refused MESH-SVID-EXPIRED once either
// has expired, or when this pod's SVID has not been read for ownMaxAge. With SPIRE away no SVID is
// renewed, and a proxy checks certificates only when a connection is set up; this check holds on a
// reused or resumed connection too.
type SVIDFreshness struct {
	// OwnCertsURL is the sidecar's admin certificate dump, http://127.0.0.1:15000/certs for Istio.
	OwnCertsURL string `json:"own_certs_url"`
}

const (
	ownPollEvery = 5 * time.Second
	ownMaxAge    = 15 * time.Second // three polls: a read that keeps failing refuses
)

// ownSVID holds the expiry of this pod's own SVID as its sidecar serves it.
type ownSVID struct {
	url    string
	client *http.Client
	mu     sync.Mutex
	until  time.Time // the earliest NotAfter of the SPIFFE certificates the sidecar holds
	readAt time.Time
}

func newOwnSVID(url string) *ownSVID {
	// No redirect is followed: the read stays on the loopback address it was configured with.
	return &ownSVID{url: url, client: &http.Client{Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// state is the expiry last read and whether a read no older than ownMaxAge found a SPIFFE
// certificate valid at now.
func (o *ownSVID) state(now time.Time) (time.Time, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.until, !o.readAt.IsZero() && now.Sub(o.readAt) <= ownMaxAge && now.Before(o.until)
}

// Run reads the sidecar's certificates at once and every ownPollEvery until ctx ends.
func (o *ownSVID) Run(ctx context.Context) {
	t := time.NewTicker(ownPollEvery)
	defer t.Stop()
	for {
		o.read(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (o *ownSVID) read(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.url, nil)
	if err != nil {
		return
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}
	until, ok := spiffeExpiry(io.LimitReader(resp.Body, 1<<20))
	if !ok {
		return
	}
	o.mu.Lock()
	o.until, o.readAt = until, time.Now()
	o.mu.Unlock()
}

// spiffeExpiry is the earliest expiration_time of the SPIFFE (URI SAN spiffe://) certificates in an
// Envoy admin /certs dump.
func spiffeExpiry(r io.Reader) (time.Time, bool) {
	var dump struct {
		Certificates []struct {
			CertChain []struct {
				SubjectAltNames []struct {
					URI string `json:"uri"`
				} `json:"subject_alt_names"`
				ExpirationTime time.Time `json:"expiration_time"`
			} `json:"cert_chain"`
		} `json:"certificates"`
	}
	if json.NewDecoder(r).Decode(&dump) != nil {
		return time.Time{}, false
	}
	var until time.Time
	for _, c := range dump.Certificates {
		for _, leaf := range c.CertChain {
			for _, san := range leaf.SubjectAltNames {
				if strings.HasPrefix(san.URI, "spiffe://") && (until.IsZero() || leaf.ExpirationTime.Before(until)) {
					until = leaf.ExpirationTime
				}
			}
		}
	}
	return until, !until.IsZero()
}
