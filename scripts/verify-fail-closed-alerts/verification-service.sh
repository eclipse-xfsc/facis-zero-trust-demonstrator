#!/usr/bin/env bash
# The real verification service on a kind cluster for scripts/verify-fail-closed-alerts: its chart and
# image (VS_IMAGE, <repository>@sha256:<digest>) in namespace NS (default zt52-vs, outside the planes and
# the mesh), with a throwaway PostgreSQL and a dev-mode OpenBao (transit) beside it, and a FIXTURE trust
# list naming a fresh issuer key, as scripts/verify-verification-service does it. The PostgreSQL password
# is generated here too. Ready means PostgreSQL
# answers and an issuer is trusted. The OpenBao dev token is generated here, goes to a Secret from a
# file and is never printed. Kind only.
#
#   KUBE_CONTEXT=kind-... VS_IMAGE=... scripts/verify-fail-closed-alerts/verification-service.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
CTX=${KUBE_CONTEXT:?}; case $CTX in kind-?*) ;; *) echo "kind only" >&2; exit 2 ;; esac
NS=${NS:-zt52-vs}
: "${VS_IMAGE:?}"
. scripts/tools/pins.env
k() { kubectl --context "$CTX" "$@"; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
openssl rand -hex 16 | tr -d "\n" > "$work/root"
openssl rand -hex 16 | tr -d "\n" > "$work/pg"
printf 'postgres://postgres:%s@postgres:5432/verification?sslmode=disable' "$(cat "$work/pg")" > "$work/url"
k create namespace "$NS"
k -n "$NS" create secret generic openbao-dev --from-file=token="$work/root"
k -n "$NS" create secret generic postgres-dev --from-file=password="$work/pg"
k -n "$NS" apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres}
spec:
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      containers:
        - name: postgres
          image: "$POSTGRES_IMAGE"
          env: [{name: POSTGRES_PASSWORD, valueFrom: {secretKeyRef: {name: postgres-dev, key: password}}}, {name: POSTGRES_DB, value: verification}]
          readinessProbe: {exec: {command: [pg_isready, -h, 127.0.0.1, -U, postgres]}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: postgres}
spec: {selector: {app: postgres}, ports: [{port: 5432}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: openbao}
spec:
  selector: {matchLabels: {app: openbao}}
  template:
    metadata: {labels: {app: openbao}}
    spec:
      containers:
        - name: openbao
          image: "$OPENBAO_IMAGE"
          args: [server, -dev]
          env:
            - {name: BAO_DEV_LISTEN_ADDRESS, value: "0.0.0.0:8200"}
            - {name: BAO_DEV_ROOT_TOKEN_ID, valueFrom: {secretKeyRef: {name: openbao-dev, key: token}}}
            - {name: SKIP_SETCAP, value: "true"}
          readinessProbe: {httpGet: {path: /v1/sys/health, port: 8200}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: openbao}
spec: {selector: {app: openbao}, ports: [{port: 8200}]}
YAML
k -n "$NS" rollout status deploy/postgres deploy/openbao --timeout=180s
k -n "$NS" exec -i deploy/openbao -- sh -c 'IFS= read -r BAO_TOKEN || [ -n "$BAO_TOKEN" ]; export BAO_TOKEN BAO_ADDR=http://127.0.0.1:8200; bao secrets enable transit' < "$work/root"
k -n "$NS" create secret generic verification-service-database --from-file=url="$work/url"
k -n "$NS" create secret generic verification-service-credentials --from-file=openbao-token="$work/root"
openssl ecparam -name prime256v1 -genkey -noout -out "$work/issuer.pem" 2>/dev/null
openssl pkey -in "$work/issuer.pem" -pubout -outform DER -out "$work/issuer.der"
x=$(tail -c 64 "$work/issuer.der" | head -c 32 | b64url); y=$(tail -c 32 "$work/issuer.der" | b64url)
issuer=https://issuer.zone-a.trust.invalid
jq -n --arg iss "$issuer" --arg x "$x" --arg y "$y" '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: "issuer-1"}]}}' > "$work/issuer-keys.json"
jq -n --arg iss "$issuer" '{TrustServiceStatusList: {FrameworkInformation: {FrameworkName: {Name: "FIXTURE pinned trust list"}},
  TrustServiceProviderList: {TrustServiceProvider: [{TSPServices: {TSPService: [{ServiceTypeIdentifier: $iss, ServiceCurrentStatus: "active"}]}}]}}}' > "$work/trust-list.fixture.json"
k -n "$NS" create configmap verification-service-trust \
  --from-file=issuer-keys.json="$work/issuer-keys.json" --from-file=trust-list.fixture.json="$work/trust-list.fixture.json"
td=$(k -n spire-system get configmap spire-server -o jsonpath='{.data.server\.conf}' | jq -r '.server.trust_domain')
helm --kube-context "$CTX" install verification-service deployment/helm/verification-service -n "$NS" --wait --timeout 5m \
  --set image.repository="${VS_IMAGE%@*}" --set image.digest="${VS_IMAGE#*@}" \
  --set issuer=https://verification.zone-a.trust.invalid --set "callers={spiffe://$td/ns/ztd-data/sa/ztd-token-store}" \
  --set database.existingSecret=verification-service-database --set openbao.address=http://openbao:8200 \
  --set openbao.existingSecret=verification-service-credentials --set trust.existingConfigMap=verification-service-trust \
  --set trust.fixtureTrustListKey=trust-list.fixture.json \
  --set "acceptedVCT={https://facis.example/credentials/participant}" \
  --set "statusPrefixes={https://status.zone-a.trust.invalid/lists/}" --set mesh.trustDomain="$td"
k -n "$NS" get deploy verification-service
