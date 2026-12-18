# Release image set: platform, where it runs, admission of a non-Linux image

Release manifest: `v0.1.0-rc.2`, revision `005164e5faa8969de9e1d0e4297e39a91bf49de1`, 23 images; read 2026-12-04T10:04:43Z.

| Image | Manifest | Platform | Running by digest |
|---|---|---|---|
| `access-runner` `sha256:d42d466f6902d515d5123df968a4cc9a12fb5ddfea46d409738e41d81915abab` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `admission-provider` `sha256:fd7227229be96e2c5fb5c43bfa46b70b9974821af1f12d40c316938c864c176d` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-a gatekeeper-system/ztd-admission-provider-5dfb79c65c-2mnx6 (provider); zone-a gatekeeper-system/ztd-admission-provider-5dfb79c65c-lzkfq (provider); zone-b gatekeeper-system/ztd-admission-provider-5dfb79c65c-6wlr9 (provider); zone-b gatekeeper-system/ztd-admission-provider-5dfb79c65c-8zkkm (provider) |
| `atls-gateway` `sha256:fcf37c4962cc013269accd887fe6a39a6f9021490966c5e3a79997b65117b0cd` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `cmcd` `sha256:25c8a03578365dc815b7a2f408ccd1bb900cc21d960f8b7737ac31b6348765e0` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `connector` `sha256:ef6ee90cdb82f4db855d5fce8327d4c9cb1e0ec1e163af7fc50bd8ff0e03c711` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-connector-7f5b8cf56d-gzdbj (connector) |
| `envoy-runtime` `sha256:2f4c63bae7a5b3ece12c315e3bd49a90f7eae15e791227b973ebadb024f8eb51` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-a tenant-a/tenant-data-6bc4db446-ltwzl (envoy); zone-a tenant-b/tenant-data-58c7bd7f4c-fh2j8 (envoy); zone-a ztd-data/ztd-guard-67b8d86b9d-lsxfz (envoy) |
| `estserver` `sha256:bddef9d0324ac8fa5b34b1b00eaf1254802d8cf736d5d9601dd12299ce4d41a9` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `feed-bridge` `sha256:7eb8cd48f73b1ebf57775bdd626e9507e766423ba0e44cf945fe6f54835eb328` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `guard` `sha256:ee1f5ac6af2961b2284d68b4ad77009099daa3115915e9b2b4dd0fd0e1da320c` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-a ztd-data/ztd-guard-67b8d86b9d-lsxfz (guard) |
| `orce` `sha256:340a1d55f367ba9b9388029cf2fe165be63f8fcaa3a0b25db094c4f78869a4b9` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `participant` `sha256:7480fc44520072e2c8f24a1254e4469e5efd84a9938b91b68099e7d16e3b4b62` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-participant-bfcfb4ff8-zkrr9 (ztd-participant) |
| `policy-evaluator` `sha256:52074a1aff1eb79172e248fb458e5690197e0972dafc3f1b2d70765e842de5ae` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-a ztd-data/ztd-policy-evaluator-6c7dcff857-rdfqw (policy-evaluator) |
| `postgres-runtime` `sha256:c1097dbc2cb405c32a7fdcab3ab5b79d9bc694e00d350d905ffc619399c0eca8` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-postgres-554f6b8fc8-sflff (postgres) |
| `protected-resource` `sha256:71f274f0d978df1668e460e829eaa18be16674fa1bc4d439e1ebabaa9dab9dca` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-protected-resource-688bd9f4f7-wk8hg (ztd-protected-resource) |
| `proxy-runtime` `sha256:9ea7d6ae10dc76e3d07b4e89b763e8401c363c2d84b58697218cbb514ba5abe4` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-connector-7f5b8cf56d-gzdbj (istio-proxy); zone-b ztd-m3-b/ztd-participant-bfcfb4ff8-zkrr9 (istio-proxy); zone-b ztd-m3-b/ztd-postgres-554f6b8fc8-sflff (istio-proxy); zone-b ztd-m3-b/ztd-protected-resource-688bd9f4f7-wk8hg (istio-proxy); zone-b ztd-m3-b/ztd-token-store-5ddfcd477f-mjf9q (istio-proxy) |
| `tcr` `sha256:2b98fe1abd68b833f42b861da38cf700f12968d6e7fa6221bdb20afc046497ff` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-mgmt/ztd-tcr-5b5c6598c-t4pks (tcr) |
| `token-store` `sha256:037c6361ee3e5564556449a6fa5dbd92bd2bda9ce096266b1034d1dbb399085c` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-m3-b/ztd-token-store-5ddfcd477f-mjf9q (server) |
| `trace-echo` `sha256:85e56f8e793c8abad26d7affc1f8d2a7cb6b02a645b3444cc30750ee046b00aa` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `train-writer` `sha256:73fe908dbe209d5b0533722f34eb82e52c724d622705fbdb7f72990b79fa9c39` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | zone-b ztd-train-writer/train-writer-6c75b78cb9-mnqlc (writer) |
| `tsa-bundle` `sha256:81229cc72e870c804ab58c216a2bf808c2e7fb4ed934f05fe777ddd57c17f64b` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `tsa-git` `sha256:21c16abb95ee8dbe5b95bb3af2a97fe60aecd15fc4f3ee8453e006a5879ba395` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `tspa` `sha256:2a10e0f696293993f99de2bfb32f798f5ac24dce01e96e4a037709b6977511c1` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |
| `verification-service` `sha256:53e6258e841618350533ddb889950f71c5cf13785c042ee00421325260f94862` | `application/vnd.docker.distribution.manifest.v2+json` | `linux/amd64` | **not running on any cluster read** |

Clusters read: zone-a zone-b 

## Admission of a non-Linux image (server-side dry run, nothing stored)

```
zone-a windows (ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/windows@sha256:0d6b4a6b863b614d5f2e6fb68b3714ee6cad7a5b7974de98de7ae1f88e9f3887): Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: [ztd-verified-images] ADM-NOT-LINUX: ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/windows@sha256:0d6b4a6b863b614d5f2e6fb68b3714ee6cad7a5b7974de98de7ae1f88e9f3887: image configuration declares os "windows" 
zone-a app (ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/app@sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764): pod/ztd-zt13-app 
zone-b windows (ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/windows@sha256:0d6b4a6b863b614d5f2e6fb68b3714ee6cad7a5b7974de98de7ae1f88e9f3887): Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: [ztd-verified-images] ADM-NOT-LINUX: ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/windows@sha256:0d6b4a6b863b614d5f2e6fb68b3714ee6cad7a5b7974de98de7ae1f88e9f3887: image configuration declares os "windows" 
zone-b app (ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/app@sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764): pod/ztd-zt13-app 
```
