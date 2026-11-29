default:
    @just --list

# build the backend binary
build:
    go build -o pasadizo-check ./cmd/pasadizo-check

# build the Linux binaries that a server needs
release:
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/pasadizo-check-linux-amd64 ./cmd/pasadizo-check
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/pasadizo-check-linux-arm64 ./cmd/pasadizo-check

test:
    go test -race -v ./... -covermode=atomic -coverprofile=coverage.out

# lint for Linux too: the SYN and TCP_INFO code only builds there
lint:
    golangci-lint run -c .golangci.yml
    GOOS=linux golangci-lint run -c .golangci.yml

# the page's helper tests
test-web:
    node --test web/tests/*.test.mjs

tidy:
    go mod tidy

update:
    go get -u ./... && go mod tidy

# plaintext backend on :8080 and the page on :8000, for local work
dev:
    #!/usr/bin/env bash
    set -euo pipefail
    PASADIZO_CHECK_HTTP__LISTEN=127.0.0.1:8080 go run ./cmd/pasadizo-check serve &
    trap 'kill %1' EXIT
    echo "open http://localhost:8000/?backend=http://127.0.0.1:8080"
    python3 -m http.server -d web -b 127.0.0.1 8000
