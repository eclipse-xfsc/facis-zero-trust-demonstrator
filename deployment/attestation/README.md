# Attestation configuration

One file per zone: the measured containers whose values the zone's mock attestation evidence
carries and its reference values check. A change here is a change of the zone's measurements and
goes through review like any other. The format, the provisioning steps and the proof are in
[docs/attestation-provisioning.md](../../docs/attestation-provisioning.md).

The `rootfs_sha256` of each `atls-gateway` is the value `attestation-provision rootfs` gives for the
gateway image the zone pins (`deployment/helm/ztd/zones/<zone>.yaml`); it replaced the mock value, the
SHA-256 of `facis-ztd <zone> atls-gateway rootfs 1`. Both zones pin one image, so both files carry the
same value. The image is copied from the registry by its digest with the pinned `oras`, not saved
by `docker save` (from Docker's classic image store that names a manifest Docker generates, not the
pinned one, and the command refuses it). `scripts/attestation-provision/check-measurement.sh` ties it to that image and to the
zone's TRAIN record, and the mock value now fails it with any image. A new pin needs the value
`attestation-provision rootfs` gives for that image, never a value written by hand. That ties the
value in Git to the image, but nothing measures the running container: the runtime evidence is still
the mock attester's, so the evidence stays a mock (ADR-0011). The OCI configuration in these files stays
declared. See [docs/attestation-provisioning.md](../../docs/attestation-provisioning.md), "The rootfs
digest and the pinned image".
