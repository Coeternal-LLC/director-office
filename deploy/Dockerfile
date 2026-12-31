# Reproducible build: anyone who checks out the same commit and builds with the same
# SOURCE_DATE_EPOCH (the commit time) and rewrite-timestamp gets the same image digest.
# See deploy/README.md.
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

FROM scratch
LABEL org.opencontainers.image.source=https://github.com/Coeternal-LLC/director-office
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/director-office /director-office
COPY charter/ /app/charter/
EXPOSE 8080
ENTRYPOINT ["/director-office"]
