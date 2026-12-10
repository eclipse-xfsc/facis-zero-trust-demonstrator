# Preserve Envoy v1.36.10 and apply the distribution's OpenSSL, APT and glibc security updates.
FROM docker.io/envoyproxy/envoy@sha256:3a76238cdf52c7a3e33951f44c02d694108e6481feffe6663bf9319f55ec1394
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3=3.0.2-0ubuntu1.31 openssl=3.0.2-0ubuntu1.31 \
    apt=2.4.15ubuntu0.1 libapt-pkg6.0=2.4.15ubuntu0.1 \
    libc6=2.35-0ubuntu3.19 libc-bin=2.35-0ubuntu3.19 \
 && rm -rf /var/lib/apt/lists/*
