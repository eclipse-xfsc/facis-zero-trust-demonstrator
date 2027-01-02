# log-redact - job (init step)
- Role: init container of the OCM wallet signer pod: `log-redact install /redact/log-redact` copies the redactor into an emptyDir the signer then runs it from (deployment/helm/ocm-wallet/templates/signer.yaml:115-127; cmd/log-redact/main.go:14-19).
- Pod runs: `/log-redact install /redact/log-redact` with /redact an emptyDir, as the image user 65532; it is the whole role of this image in the chart, so it runs as the pod's only container.
- Test config: none needed.
- Local docker (`--network none --read-only -u 65532:65532`, /redact tmpfs or bind dir): exit 0, no output; the bind run left /redact/log-redact, an executable static x86-64 ELF (3.2 MB, mode r-xr-xr-x).
- Expected cluster outcome: job exit 0 (pod phase Succeeded).
- `run -- PROGRAM` mode (wrapping the signer) is not exercised: it needs the signer image, which is not this image.
