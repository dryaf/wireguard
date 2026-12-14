# Base images pin multi-platform manifests, not mutable tags.
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde AS osv

# Optional dnsfilter: fixed upstream source, toolchain, module sums and runtime.
# This target also builds remotely using only this Dockerfile as its context.
FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS dnsfilter-build
ENV GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org CGO_ENABLED=0 GOFLAGS=-mod=readonly GOMAXPROCS=2
WORKDIR /src
RUN wget --https-only --timeout=60 --tries=3 -q -O /tmp/source.tar.gz https://codeload.github.com/dryaf/dnsfilter/tar.gz/ce31607b692053742745d29cb282612fbd72ab7b \
    && printf '%s  /tmp/source.tar.gz\n' 688a831dca857e481cb8e81384e5d2336c9dbbddcf210e5234184cb9d7a030da | sha256sum --check \
    && tar -xzf /tmp/source.tar.gz --strip-components=1 -C /src \
    && rm /tmp/source.tar.gz
# Retain the x/net security update and pin the full resulting module selection.
RUN go mod edit -require=golang.org/x/net@v0.65.0 -require=golang.org/x/sys@v0.51.0 \
      -require=golang.org/x/crypto@v0.61.0 -require=golang.org/x/text@v0.45.0 \
    && printf '%s\n' \
      'golang.org/x/crypto v0.61.0 h1:+NM0C+V6ik1W6g+IfnOCluS/oMe9xRcsUPWL5QRmLqU=' \
      'golang.org/x/crypto v0.61.0/go.mod h1:TGXmdml0XUWQoOrnHpTCpkjJrNiVRC+uPNmK7V7E5Zs=' \
      'golang.org/x/net v0.65.0 h1:NiZK95UyWpPSIeZVsl5H2z+a8qIkbdgqW0FklA2Bpmw=' \
      'golang.org/x/net v0.65.0/go.mod h1:ZX1VKpGHFtZWlJzoohc4zR6CQMLvEsAdDFWxAOLWRwQ=' \
      'golang.org/x/sys v0.51.0 h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=' \
      'golang.org/x/sys v0.51.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=' \
      'golang.org/x/text v0.45.0 h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=' \
      'golang.org/x/text v0.45.0/go.mod h1:HyjXI45nxFL2/k49Jgo8aVuS9htpab6JRFtRaNntmaU=' >> go.sum \
    && LC_ALL=C sort -o go.sum go.sum \
    && sha256sum go.mod go.sum > /tmp/modules.sha256 \
    && go mod download \
    && go mod verify \
    && sha256sum --check /tmp/modules.sha256
# The generated SQLite package is large even when storage is disabled. Leave
# space inside Podman's 1 GiB limit and reuse compiled dependencies in both steps.
ENV GOMAXPROCS=1 GOMEMLIMIT=512MiB
RUN --network=none go test -p 1 -trimpath -buildvcs=false ./... \
    && go build -p 1 -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o /out/dns-filter ./service \
    && sha256sum --check /tmp/modules.sha256

FROM gcr.io/distroless/static-debian13:nonroot@sha256:18f4cc26c9ffa7f20a359298be7deadac5c607c8e03a02b8119f1a5fc2f82c99 AS dnsfilter-runtime
LABEL org.opencontainers.image.source="https://github.com/dryaf/dnsfilter" \
    org.opencontainers.image.version="v1.0.0" \
    org.opencontainers.image.revision="ce31607b692053742745d29cb282612fbd72ab7b"
COPY --from=dnsfilter-build --chmod=0555 /out/dns-filter /dns-filter
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/dns-filter"]
CMD ["-configFile", "/etc/dnsfilter.yml"]

FROM docker.io/library/python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS os-base

# Immutable, signed Debian repositories also fix the OS dependency resolution.
ARG DEBIAN_SNAPSHOT=20261211T000000Z
RUN printf 'Types: deb\nURIs: https://snapshot.debian.org/archive/debian/%s/\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\nCheck-Valid-Until: no\n\nTypes: deb\nURIs: https://snapshot.debian.org/archive/debian-security/%s/\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\nCheck-Valid-Until: no\n' "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/debian.sources \
    && apt-get update --error-on=any \
    && apt-get upgrade --yes --no-install-recommends \
    && apt-get install --yes --no-install-recommends ca-certificates make \
    && rm -rf /var/lib/apt/lists/*

# Debian 13's SSH client does not contain the 10.4-10.6 upstream security fixes.
# Build only our client tools from the release archive; no compiler enters base.
FROM os-base AS openssh-build
RUN apt-get update --error-on=any \
    && apt-get install --yes --no-install-recommends build-essential curl libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl --fail --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 \
      https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p1.tar.gz -o source.tar.gz \
    && printf '%s  source.tar.gz\n' a9dc9565dffe8640f64d863cd29a32bc4a3dbdec0566a7fc44c5d6ee767d5f39 | sha256sum --check \
    && tar -xzf source.tar.gz --strip-components=1 \
    && rm source.tar.gz
RUN --network=none ./configure --prefix=/opt/openssh --sysconfdir=/etc/ssh --without-zlib \
    && make -j2 ssh scp sftp ssh-keygen ssh-keyscan ssh-agent ssh-add ssh-pkcs11-helper ssh-sk-helper \
    && make -j2 unit \
    && mkdir -p /out/bin /out/libexec /out/share/licenses/openssh \
    && cp ssh scp sftp ssh-keygen ssh-keyscan ssh-agent ssh-add /out/bin/ \
    && cp ssh-pkcs11-helper ssh-sk-helper /out/libexec/ \
    && cp LICENCE /out/share/licenses/openssh/ \
    && /out/bin/ssh -V

FROM os-base AS base
COPY --from=openssh-build /out/ /opt/openssh/
ENV PATH=/opt/openssh/bin:$PATH

ARG WG_UID=65532
ARG WG_GID=65532
RUN if ! getent group "$WG_GID" >/dev/null; then groupadd --gid "$WG_GID" wireguard; fi \
    && useradd --uid "$WG_UID" --gid "$WG_GID" --no-log-init --no-create-home --home-dir /tmp/wireguard wireguard \
    && mkdir -p /workspace/clients /workspace/locks /run/wireguard /opt/collections \
    && touch /run/wireguard/inventory.ini /run/wireguard/known_hosts /run/wireguard/ssh-agent

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ONLY_BINARY=:all: \
    PIP_INDEX_URL=https://pypi.org/simple \
    UV_DEFAULT_INDEX=https://pypi.org/simple \
    UV_PYTHON_DOWNLOADS=never \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_SYSTEM_CERTS=true \
    ANSIBLE_HOME=/tmp/ansible \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible/local \
    ANSIBLE_COLLECTIONS_PATH=/opt/collections \
    XDG_CACHE_HOME=/tmp/cache
WORKDIR /workspace

FROM base AS lock-tools
COPY --from=uv /uv /usr/local/bin/uv
COPY requirements.in requirements-dev.in requirements.txt requirements-dev.txt requirements.yml ./
COPY scripts/dependency_lock.py scripts/dependency_lock.py
USER ${WG_UID}:${WG_GID}
ENTRYPOINT ["python", "scripts/dependency_lock.py"]

# Scan inputs and exported images without access to the container engine socket.
FROM os-base AS osv-tools
WORKDIR /workspace
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY requirements.in requirements-dev.in requirements.txt requirements-dev.txt ./
COPY locks/requirements.lock locks/requirements-dev.lock locks/
COPY scripts/osv_report.py scripts/osv_report.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 XDG_CACHE_HOME=/tmp/osv-cache GOMAXPROCS=2
ENTRYPOINT ["osv-scanner"]

FROM osv-tools AS security-tools
COPY scripts/security_scan.py scripts/security_advice.py scripts/security_changes.py \
    scripts/security_overview.py scripts/ubuntu_vex.py scripts/ubuntu_osv.py scripts/cli_output.py scripts/
ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/databases
ENTRYPOINT ["python", "scripts/security_scan.py"]

FROM base AS python-deps
COPY requirements.in requirements-dev.in requirements.txt requirements-dev.txt requirements.yml ./
COPY locks/ ./locks/
COPY scripts/dependency_lock.py scripts/dependency_lock.py
RUN python scripts/dependency_lock.py check \
    && python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --force-reinstall --require-hashes --only-binary=:all: -r locks/requirements.lock \
    && /opt/venv/bin/python -m pip check \
    && chmod -R u=rwX,go=rX /workspace \
    && rm -rf /tmp/ansible /tmp/wireguard /tmp/cache
ENV PATH=/opt/venv/bin:$PATH

FROM python-deps AS controller
RUN python scripts/dependency_lock.py install-collections \
    && rm -rf /tmp/ansible /tmp/wireguard /tmp/cache
COPY . .
RUN chmod -R u=rwX,go=rX /workspace /opt/collections
USER ${WG_UID}:${WG_GID}
ENTRYPOINT ["python", "scripts/container_cli.py"]

# The audit image does not contain project playbooks, tests or application sources.
FROM python-deps AS dev
COPY scripts/container_cli.py scripts/gateway.py scripts/cli_output.py scripts/
RUN python -m pip install --force-reinstall --require-hashes --only-binary=:all: -r locks/requirements-dev.lock \
    && python -m pip check
USER ${WG_UID}:${WG_GID}
ENTRYPOINT ["python", "scripts/container_cli.py"]

FROM python-deps AS network-tools
RUN apt-get update --error-on=any \
    && apt-get install --yes --no-install-recommends wireguard-tools qrencode zbar-tools python3-pyroute2 iproute2 iptables procps systemd dbus ufw fail2ban python3-systemd unattended-upgrades openssh-server apparmor \
    && rm -rf /var/lib/apt/lists/* /tmp/ansible /tmp/wireguard /tmp/cache

# Keep the host rehearsal independent of gateway files and packages.
FROM network-tools AS host-tests
RUN dpkg --purge wireguard-tools && test ! -e /etc/wireguard
COPY --from=controller /workspace /workspace
COPY --from=controller /opt/collections /opt/collections

FROM network-tools AS network-tests
COPY --from=controller /workspace /workspace
COPY --from=controller /opt/collections /opt/collections
RUN mkdir -p /usr/local/lib/wireguard-manager \
    && cp files/wireguard_config.py files/wireguard_export.py files/wireguard_manager.py files/wireguard_update_only.py files/wireguard_policy.py files/wireguard_rosenpass.py files/wireguard_firewall.py filter_plugins/wireguard.py /usr/local/lib/wireguard-manager/ \
    && chmod 700 /usr/local/lib/wireguard-manager /usr/local/lib/wireguard-manager/*.py \
    && rm -rf /tmp/ansible /tmp/wireguard /tmp/cache

FROM controller AS dnsfilter-tests
COPY --from=dnsfilter-build --chmod=0555 /out/dns-filter /opt/dnsfilter/dns-filter

# Only the controller renewal commands need an ACME client.
FROM openssh-build AS lego-build
RUN case "$(dpkg --print-architecture)" in \
        amd64) arch=amd64; checksum=bab5a59a03228831202508fb714d528d2a5fd354ffc604e6f95bb70df88942ed ;; \
        arm64) arch=arm64; checksum=6c55e6371a2fde96162029a54a066c9ec4b40bdee6797e529e9a6d553e5e911d ;; \
        *) exit 1 ;; \
    esac \
    && curl --fail --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 \
        "https://github.com/go-acme/lego/releases/download/v5.10.2/lego_v5.10.2_linux_${arch}.tar.gz" -o lego.tar.gz \
    && printf '%s  lego.tar.gz\n' "$checksum" | sha256sum --check \
    && tar -xzf lego.tar.gz lego LICENSE

FROM controller AS renewal
COPY --from=lego-build --chmod=0555 /src/lego /usr/local/bin/lego
COPY --from=lego-build /src/LICENSE /usr/local/share/licenses/lego/LICENSE

FROM controller AS runtime
