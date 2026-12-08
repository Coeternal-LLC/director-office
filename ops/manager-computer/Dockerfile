# The manager's computer: a Debian shell with git, Node and wrangler. The donor image ships the
# shim that @cloudflare/sandbox's Files and DirectoryBackup run; keep its tag equal to the
# installed @cloudflare/sandbox version (package.json).
ARG SANDBOX_TOOLS_IMAGE=docker.io/cloudflare/sandbox:1.0.3
FROM ${SANDBOX_TOOLS_IMAGE} AS sandbox-tools

FROM node:22-trixie-slim
COPY --from=sandbox-tools /usr/local/bin/sandbox-shim /usr/local/bin/sandbox-shim
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl git jq procps \
  && rm -rf /var/lib/apt/lists/* \
  && npm install -g wrangler@4.171.1 \
  && mkdir -p /workspace
COPY --chmod=0755 webfront.mjs /usr/local/bin/webfront
COPY step.sh /usr/local/bin/step
RUN chmod 0755 /usr/local/bin/step
WORKDIR /workspace
CMD ["sleep", "infinity"]
