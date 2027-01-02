# The token path's positive slice on a zone: 2026-12-10T10:27:26Z
== 0 images from the working tree, kind with Cilium, the registry beside it
      the slice's images are in kind-registry-wallet-presentation:5000 by digest; kind ztd-wallet-presentation runs Cilium 1.20.2
== 1 zone: installed by the zone installer, OpenBao bootstrapped with Kubernetes auth
PASS  1a the installer's eight releases are deployed, as Helm lists them (ztd, spire-crds, spire, istio-base, istiod, istio-cni, zone-policy, ztd-openbao; the zone file's trust domain is kind.facis-ztd.local), with istio-system's PeerAuthentication default STRICT and its AuthorizationPolicy default-deny an ALLOW without a rule
PASS  1b OpenBao is bootstrapped with Kubernetes auth on this new cluster: the bootstrap Job's log names the roles ztd-connector and ztd-token-store written, the signing keys connector-at and ztd-token-store created, and the root token revoked and removed; the bootstrap Secret is in state configured and its keys are kubernetes-auth, state, unseal-key and verify-token: no root-token
PASS  1c the Secrets of ztd-mgmt that carry the label ztd.facis.io/service-token are exactly those of the zone file's openbaoServiceTokens (ztd-openbao-ocm-wallet), and over every ClusterRoleBinding system:auth-delegator is bound to ztd-mgmt/ztd-openbao alone
# stopped after group 1 (TOKEN_PATH_STOP_AFTER_ZONE): not a run of the proof. The zone is left for scripts/install-token-path/install.sh --values <out>/zone/values, context kind-ztd-wallet-presentation, EXPECTED_CLUSTER_UID=059e0da7-4ec0-475d-807b-7ab3fa2112e0
