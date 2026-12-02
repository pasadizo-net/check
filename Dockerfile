# The backend (with the page embedded) as a small image:
#   docker run -p 443:443 -p 8443:8443/tcp -p 8443:8443/udp ghcr.io/pasadizo-net/check
# It cross-compiles on the build machine, so a multi-arch build needs no
# emulation. Give it a config file (/etc/pasadizo-check/config.toml) or
# PASADIZO_CHECK_* variables. It runs as nonroot; reading a root-only
# certificate (a Traefik acme.json) needs `--user 0` and a read-only mount.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w" -o /out/pasadizo-check ./cmd/pasadizo-check

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pasadizo-check /usr/local/bin/pasadizo-check
EXPOSE 443/tcp 8443/tcp 8443/udp 53/tcp 53/udp
ENTRYPOINT ["/usr/local/bin/pasadizo-check"]
CMD ["serve"]
