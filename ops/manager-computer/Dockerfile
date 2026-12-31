# The manager's computer: a Debian shell with git, Node and wrangler. The donor image ships the
# shim that @cloudflare/sandbox's Files and DirectoryBackup run; keep its tag equal to the
# installed @cloudflare/sandbox version (package.json).
ARG SANDBOX_TOOLS_IMAGE=docker.io/cloudflare/sandbox:1.0.3
FROM ${SANDBOX_TOOLS_IMAGE} AS sandbox-tools

FROM golang:1.25-bookworm AS supervisor
COPY step/ /build/
RUN cd /build && CGO_ENABLED=0 GO111MODULE=off GOPROXY=off go build -trimpath -o /step .

FROM node:22-trixie-slim
COPY --from=sandbox-tools /usr/local/bin/sandbox-shim /usr/local/bin/sandbox-shim
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl git jq procps util-linux \
  && rm -rf /var/lib/apt/lists/* \
  && npm install -g wrangler@4.171.1 \
  && test "$(id -u node)" = 1000 \
  && install -d -m 0700 /run/office-step \
  && install -d -m 0755 -o node -g node /workspace
COPY --from=supervisor /step /usr/local/bin/step
RUN chmod 0755 /usr/local/bin/step
WORKDIR /workspace
CMD ["sleep", "infinity"]
