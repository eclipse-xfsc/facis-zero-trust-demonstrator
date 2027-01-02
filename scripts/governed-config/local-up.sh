#!/usr/bin/env bash
# Prepare and start the disposable local services that consume the five IF-06 configuration classes
# of scripts/governed-config/local.cjs: two Resources, two participant backends, the journey entry,
# the zone A / zone B attested-channel peers with their cmcd, the cloud-api stand-in and a CoreDNS
# container serving the test zone zt80.test. Host processes on 127.0.0.1, plus one container.
#
#   LOCAL_RUN=<absolute dir> scripts/governed-config/local-up.sh        # stop: node local.cjs down
#
# CLOUD_TOKEN_FILE, when set, names a read-only GitHub token file: the real adapter then calls
# api.github.com instead of the stand-in. Docker runs on DOCKER_CONTEXT (default desktop-linux).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
: "${LOCAL_RUN:?LOCAL_RUN must name the run directory}"
run=$LOCAL_RUN
mkdir -p "$run/bin" "$run/cloud" "$run/records"
chmod 700 "$run"
cd "$root"
commit=$(git rev-parse HEAD)
go build -o "$run/bin/protected-resource" ./cmd/protected-resource
go build -o "$run/bin/participant" ./cmd/participant
go build -ldflags "-X main.commit=$commit -X main.dirty=false" -o "$run/bin/atls-probe" ./cmd/atls-probe
[ -x "$run/bin/cmcd" ] || GOBIN="$run/bin" go install "github.com/Fraunhofer-AISEC/cmc/cmcd@$(go list -m -f '{{.Version}}' github.com/Fraunhofer-AISEC/cmc)"
if [ ! -f "$run/atls/fixtures.json" ]; then
	ATLS_FIXTURE_DIR="$run/atls" ATLS_FIXTURE_CMCD_A=127.0.0.1:18121 ATLS_FIXTURE_CMCD_B=127.0.0.1:18122 \
		go test -count=1 -run '^TestWriteFixtures$' ./internal/atls/atlstest/ >/dev/null
fi
# The stand-in's own CA and certificate for 127.0.0.1, and a random bearer value it accepts. Both are
# local test material, not credentials of any provider.
if [ ! -f "$run/cloud/cert.pem" ]; then
	(cd "$run/cloud" && umask 077 &&
		openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=zt80-stand-in-ca \
			-keyout ca-key.pem -out ca.pem 2>/dev/null &&
		openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout key.pem -out req.pem 2>/dev/null &&
		printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >ext.cnf &&
		openssl x509 -req -in req.pem -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 -extfile ext.cnf -out cert.pem 2>/dev/null &&
		openssl rand -hex 24 >token)
fi
LOCAL_RUN=$run node "$here/local.cjs" up
echo "local services up in $run"
