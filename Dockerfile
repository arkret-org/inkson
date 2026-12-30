# syntax=docker/dockerfile:1.7
# The context contains sibling application/SDK trees. UI dependencies use Cargo.lock Git sources.
FROM rust:bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends python3 libicu72 && rm -rf /var/lib/apt/lists/*
# build_web.py checks the SDK registry with the SDK's PowerShell generator.
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x64; sha=a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb ;; \
        arm64) arch=arm64; sha=e406d329edfec0a7c14b97acfce69c58365a4c709c8b682f1b4f71c0988d8ea1 ;; \
        *) echo "Unsupported PowerShell architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 "https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/powershell-7.7.1-linux-${arch}.tar.gz" -o /tmp/pwsh.tar.gz; \
    echo "$sha  /tmp/pwsh.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/powershell; \
    tar -xzf /tmp/pwsh.tar.gz -C /opt/powershell; \
    rm /tmp/pwsh.tar.gz; \
    chmod +x /opt/powershell/pwsh; \
    ln -s /opt/powershell/pwsh /usr/local/bin/pwsh; \
    pwsh --version
RUN rustup toolchain install nightly --profile minimal --component rustfmt && rustup target add wasm32-unknown-unknown
WORKDIR /workspace
COPY arkret-rust-sdk ./arkret-rust-sdk
COPY arkret ./arkret
COPY garth ./garth
COPY chime ./chime
COPY inkson ./inkson
# The clean context has no repository metadata. Give the build guard a local
# index of all copied inputs (including ignored files) before mounting caches.
RUN git init -q && git add --force --intent-to-add .
WORKDIR /workspace/inkson
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/workspace/inkson/target \
    WASM_BINDGEN="$(python3 .ci/install-wasm-bindgen.py)" && export WASM_BINDGEN && \
    python3 scripts/build_web.py --release --out-dir /web-public
FROM nginx:1.31-alpine
ENV INKSON_STATION_URL=""
COPY --from=build /web-public /usr/share/nginx/html
COPY --from=build /workspace/inkson/docker/nginx.conf /etc/nginx/templates/default.conf.template
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1/ >/dev/null || exit 1
