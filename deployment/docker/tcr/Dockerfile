# The zone's TRAIN Trust Content Resolver (deployment/helm/tcr), built here from upstream source:
# eclipse/xfsc/train/trusted-content-resolver at 61392c46 (tag 1.0.5) with its train-shared submodule
# at 10e08aa4 (the commit the tag records), each fetched by commit hash and checked against it. Two
# patches (patches/):
#   0001  the dependencies raised to fixed releases, because the published 1.0.5 image carries dnsjava
#         3.5.3 (CVE-2024-25638, a DNSSEC validation bypass, and the KeyTrap denials of service) and an
#         old Spring, Tomcat, Netty and Bouncy Castle: Spring Boot 3.2.2 -> 3.5.16 (Spring Framework
#         6.2.19), Tomcat 10.1.62, Netty 4.1.141, Jetty 12.0.41, dnsjava 3.7.1, Jackson 2.21.9,
#         springdoc 2.8.17, Bouncy Castle 1.87, Guava, Nimbus JOSE, bitcoinj, protobuf; okhttp keeps
#         upstream's 4.12.0, now managed explicitly;
#   0002  a resolved DID document must carry the requested DID as its id, and the in-process DID
#         driver refuses HTTP redirects (a did:web document is served at the URL its DID names), each
#         with a unit test.
# Upstream's unit tests run in the build; the ones excluded below fail the same way on unmodified
# 1.0.5, because the internet fixtures they read are gone (the DNS test pointers answer SERVFAIL, the
# trust-list and DID-configuration URLs answer 404 or time out). VCResolveTest (3) is excluded too,
# since 9 Dec 2026, because it passes or fails with the order the test classes run in. Each of its
# tests puts a credential in the document loader's cache and resolves it; the loader is one static
# object, and every Spring test context built points it at that context's own cache. Run after
# TLResolverTest's context is built, VCResolveTest fills a cache the loader no longer reads, so the
# resolver fetches the credential from upstream's demo TSPA, tspa.train1.xfsc.dev, which accepted
# no connection in any build of this image read from its first, on 2 Dec 2026, to 9 Dec. The order
# is the build filesystem's; the image must build in any.
#
#   docker build --platform linux/amd64 -f deployment/docker/tcr/Dockerfile .   (the repository root)
FROM --platform=$BUILDPLATFORM maven:3.9.6-eclipse-temurin-21@sha256:8d63d4c1902cb12d9e79a70671b18ebe26358cb592561af33ca1808f00d935cb AS build
WORKDIR /build
RUN set -eu; \
    fetch() { git init -q "$1" && git -C "$1" fetch -q --depth 1 "$2" "$3" && git -C "$1" checkout -q FETCH_HEAD \
              && test "$(git -C "$1" rev-parse HEAD)" = "$3"; }; \
    fetch /build https://gitlab.eclipse.org/eclipse/xfsc/train/trusted-content-resolver.git 61392c46ee638b91ca096421203d1d408b6bc7ba; \
    test "$(git -C /build ls-tree HEAD shared)" = "$(printf '160000 commit 10e08aa4f019b99294577886b83e8470b09a2857\tshared')"; \
    fetch /build/shared https://gitlab.eclipse.org/eclipse/xfsc/train/train-shared.git 10e08aa4f019b99294577886b83e8470b09a2857
COPY deployment/docker/tcr/patches/ /patches/
RUN set -e; for p in /patches/*.patch; do git apply "$p"; done; \
    grep -q '<dnsjava.version>3.7.1</dnsjava.version>' pom.xml; \
    grep -q 'disableRedirectHandling()' service/src/main/java/eu/xfsc/train/tcr/server/config/ResolverConfig.java; \
    grep -q 'is not the requested DID' service/src/main/java/eu/xfsc/train/tcr/server/service/DIDResolver.java
RUN mvn -B -ntp -pl service -am verify -Djacoco.skip=true -Dsurefire.failIfNoSpecifiedTests=false \
      -Dtest='!DNSResolverTest,!ResolutionControllerTest#postResolveRequestShouldReturnEmptyTrustListResponse+postResolveRequestShouldReturnEmptyVCResponse+postResolveRequestShouldReturnTrustListResponse+postValidateRequestShouldReturnValidateResponse,!DIDResolverTest#testDIDConfigResolution+testDIDAndConfigResolution+testVCResolutionSuccess+testVCResolutionTwoMethods,!TLResolverTest#testTLResolveXMLUri+testTLResolveWithHash,!VCResolveTest' \
 && cp service/target/trusted-content-resolver-service-1.0.5.jar /tcr.jar

# The runtime: Temurin's Java 21 JRE on Ubuntu 24.04, run as a non-root user (on 2 Dec 2026 it scanned clean
# under the gate, where distroless java21-debian12 carried fixable Debian findings).
FROM docker.io/library/eclipse-temurin:21-jre-noble@sha256:4a673699672c04b06a19246c9e8e9ddfc2ef1bfc92a9a0848700703029a4f28b
# libsodium: the Ed25519 provider (lazysodium) loads the system library first; without it, it unpacks its
# bundled one from inside the Spring Boot jar, which fails ("URI is not hierarchical"), and then every
# Ed25519 signature, the TSPA's trust-list credential among them, fails to verify (vcVerified false).
# glibc and shadow (login, passwd; CVE-2026-150246) take the distribution's security updates
# published after the base was built.
RUN apt-get update && apt-get install -y --no-install-recommends libsodium23=1.0.18-1ubuntu0.24.04.1 \
    libc6=2.39-0ubuntu8.14 libc-bin=2.39-0ubuntu8.14 locales=2.39-0ubuntu8.14 \
    login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /tcr.jar /app/tcr.jar
USER 65532:65532
ENTRYPOINT ["java", "-jar", "/app/tcr.jar"]
