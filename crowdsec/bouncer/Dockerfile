# CrowdSec firewall bouncer (iptables/ipset) for NIB's local mode.
#
# CrowdSec publishes this bouncer as a host package and release binaries, not
# as a container image, so NIB builds one: the official static release binary
# at a pinned version, checked against its SHA-256, on Alpine with iptables and
# ipset. Built by `make install-crowdsec`.
#
# To upgrade: set BOUNCER_VERSION and both checksums from
#   gh api repos/crowdsecurity/cs-firewall-bouncer/releases/tags/<version> \
#     --jq '.assets[] | select(.name|test("linux-(amd64|arm64).tgz")) | .name + " " + .digest'

FROM alpine:3.22 AS fetch
ARG BOUNCER_VERSION=v0.0.38
ARG SHA256_AMD64=3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e
ARG SHA256_ARM64=5da2f17c05d042748fbc8eed9b8c3dfaeeac571c81b087a600fa2ba226c2116c
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH:-$(uname -m)}" in \
      amd64|x86_64) arch=amd64; sum="$SHA256_AMD64" ;; \
      arm64|aarch64) arch=arm64; sum="$SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH:-$(uname -m)}" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/b.tgz "https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/${BOUNCER_VERSION}/crowdsec-firewall-bouncer-linux-${arch}.tgz"; \
    echo "$sum  /tmp/b.tgz" | sha256sum -c -; \
    tar xzf /tmp/b.tgz -C /tmp; \
    install -m 0755 "/tmp/crowdsec-firewall-bouncer-${BOUNCER_VERSION}/crowdsec-firewall-bouncer" /usr/local/bin/crowdsec-firewall-bouncer

FROM alpine:3.22
# iptables here is the nft backend (Alpine's default), like current Debian,
# Ubuntu, Fedora and Arch hosts; make audit reports the host's backend.
RUN apk add --no-cache iptables ip6tables ipset
COPY --from=fetch /usr/local/bin/crowdsec-firewall-bouncer /usr/local/bin/crowdsec-firewall-bouncer
ENTRYPOINT ["/usr/local/bin/crowdsec-firewall-bouncer", "-c", "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"]
