# train-writer
- Role: single writer of one framework's TRAIN trust list, `writer.py run` loop (helm/train-writer/templates/deployment.yaml:36-69). Each pass first takes a Kubernetes Lease and reads the checkpoint ConfigMap via the API server (scripts/train-writer/writer.py:489-560), then reads GitHub (archives, PRs) and writes the TSPA. All three are HTTP only (writer.py:313-343); there is no file/local-repo mode, and the API server needs a SA token.
- Pod: real entrypoint `python3 writer.py run`, the chart's env with test values: all endpoints on unused loopback http://127.0.0.1:9, no BAO_ADDR (env-secrets mode), TRAIN_WRITER_NAMESPACE set, /tmp emptyDir.
- Local docker (--network none, no-new-privileges, read-only rootfs): process Running after 72 s, 0 restarts, but every pass fails at the first step:
  - `{"event":"retry","what":"GET /apis/coordination.k8s.io/v1/namespaces/ztd-imagecheck/leases/train-writer-imagecheck","attempt":4,"error":"[Errno 111] Connection refused"}`
  - `{"event":"pass-failed","error":"[Errno 111] Connection refused"}` (next pass after TRAIN_WRITER_POLL=60 s)
- Expected cluster outcome: BLOCKED: no pass can run without the Kubernetes API (Lease + checkpoint, needs SA token), GitHub and the TSPA. The pod.yaml stays Running (never Ready) looping pass-failed; it proves the process starts, not its role.
