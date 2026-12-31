# Reproducible build: anyone who checks out the same commit and builds with the same
# SOURCE_DATE_EPOCH (the commit time) and rewrite-timestamp gets the same image digest.
# See deploy/README.md.
ARG OFFICE_BUILD_PLATFORM=linux/amd64
FROM golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY go/ go/
ARG SERVICE_VERSION=dev
RUN go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X github.com/Coeternal-LLC/director-office/go/internal/config.Version=${SERVICE_VERSION}" \
      -o /out/director-office ./cmd/director-office

FROM --platform=$OFFICE_BUILD_PLATFORM rust:1.100.1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6 AS authority
WORKDIR /src
RUN set -eu; for p in musl musl-dev musl-tools; do \
      curl -qfsSL "https://deb.debian.org/debian/pool/main/m/musl/${p}_1.2.3-1_amd64.deb" -o "$p.deb"; \
    done; printf '%s\n' \
      '4fc1e3d9b579f5c682ca99a4d45aec08d72a2e6b82b4c2e1bbcb7095466ae96d  musl.deb' \
      '7c34f29a0c1aa12f6da1d25ed6de6fe6bbd9e048ee76b3dcb88c5e51fb65507f  musl-dev.deb' \
      '84f03a8373746858357a8341af823d1d1e7d1afb4e63459a73e8f6b9246291fe  musl-tools.deb' | sha256sum -c -; \
    dpkg -i musl.deb musl-dev.deb musl-tools.deb; rustup target add x86_64-unknown-linux-musl
RUN set -eu; mkdir /out; \
    curl -qfsSL https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz -o caddy.tar.gz; \
    echo '0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75  caddy.tar.gz' | sha512sum -c -; \
    tar -xzf caddy.tar.gz -C /out caddy LICENSE; mv /out/LICENSE /out/CADDY-LICENSE; \
    echo 'a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf  /out/caddy' | sha256sum -c -; \
    mkdir -m 1777 /out/tmp
COPY rust/Cargo.lock rust/Cargo.toml ./
COPY rust/src/ src/
RUN cargo fetch --locked --target x86_64-unknown-linux-musl
# age embeds translation file metadata. Give rust-embed the same epoch
# as the image exporter so a fresh Cargo extraction cannot change it.
ARG SOURCE_DATE_EPOCH=0
ENV CARGO_INCREMENTAL=0 TZ=UTC LC_ALL=C \
    CC_x86_64_unknown_linux_musl=musl-gcc CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
RUN --network=none set -eu; \
    cargo rustc --release --locked --offline --bin office-core --target x86_64-unknown-linux-musl \
      -- -C link-arg=-Wl,--no-dynamic-linker; \
    cp target/x86_64-unknown-linux-musl/release/office-core /out/; \
    sha256sum /out/office-core; \
    for bin in office-core caddy; do \
      readelf -l /out/"$bin" >/headers; readelf -d /out/"$bin" >/dynamic; \
      if grep -q INTERP /headers || grep -q NEEDED /dynamic; then exit 1; fi; \
    done

FROM scratch
LABEL org.opencontainers.image.source=https://github.com/Coeternal-LLC/director-office
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/director-office /director-office
COPY --from=authority --chmod=0555 /out/office-core /office-core
COPY --from=authority --chmod=0555 /out/caddy /usr/bin/caddy
COPY --from=authority --chmod=0444 /out/CADDY-LICENSE /usr/share/doc/caddy/LICENSE
COPY --from=authority --chmod=1777 /out/tmp/ /tmp/
COPY charter/ /app/charter/
EXPOSE 8080
ENTRYPOINT ["/director-office"]
