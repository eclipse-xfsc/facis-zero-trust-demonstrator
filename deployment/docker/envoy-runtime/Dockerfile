# Preserve Envoy v1.39.6 and apply the distribution's OpenSSL, APT and glibc security updates.
FROM docker.io/envoyproxy/envoy@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3=3.0.2-0ubuntu1.31 openssl=3.0.2-0ubuntu1.31 \
    apt=2.4.15ubuntu0.1 libapt-pkg6.0=2.4.15ubuntu0.1 \
    libc6=2.35-0ubuntu3.20 libc-bin=2.35-0ubuntu3.20 \
 && rm -rf /var/lib/apt/lists/*
