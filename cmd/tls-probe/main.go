// Command tls-probe attempts TLS 1.3, 1.2, 1.1 and 1.0 against one server, one handshake each, and
// prints what the server answered as one JSON object (internal/tlsversion). It sends no request and no
// credential. scripts/verify-tls-endpoints/verify.sh runs it for every endpoint of a target.
//
//	tls-probe [-server-name NAME] [-timeout 10s] HOST:PORT
//
// Exit status: 0 when the server accepts TLS 1.3 and refuses every older version, 1 when it does not,
// 2 for a bad argument.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tlsversion"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "tls-probe")
	name := flag.String("server-name", "", "the server name to ask for (SNI); none when empty")
	timeout := flag.Duration("timeout", 10*time.Second, "the limit of each attempt")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if _, _, err := net.SplitHostPort(flag.Arg(0)); err != nil {
		log.Error("the address is not HOST:PORT", "cause", err.Error())
		os.Exit(2)
	}
	result := tlsversion.Probe(context.Background(), flag.Arg(0), *name, *timeout)
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		log.Error("the result was not written", "cause", err.Error())
		os.Exit(2)
	}
	if !result.TLS13Only() {
		os.Exit(1)
	}
}
