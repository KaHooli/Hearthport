VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO      := GOTOOLCHAIN=local go
GOBIN   := $(shell go env GOPATH)/bin

.PHONY: build test test-pg lint generate sqlc-diff brand image run clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/hearthport ./cmd/hearthport

test:
	$(GO) test -race ./...

# Needs PostgreSQL; e.g. HEARTHPORT_TEST_POSTGRES_URLS=postgres://hp@localhost:5432/hp?sslmode=disable
test-pg:
	@test -n "$$HEARTHPORT_TEST_POSTGRES_URLS" || (echo "set HEARTHPORT_TEST_POSTGRES_URLS" && exit 1)
	$(GO) test -race ./internal/store/...

lint:
	$(GOBIN)/golangci-lint run ./...

generate:
	$(GOBIN)/sqlc generate

sqlc-diff:
	$(GOBIN)/sqlc diff

# Copy the brand artwork that the web UI embeds (TestBrandCopies checks this).
brand:
	cd assets && cp favicon.svg favicon.ico apple-touch-icon.png hearthport-mark.svg \
	   hearthport-mark-on-light.svg icon-192.png icon-512.png ../internal/web/static/brand/

image:
	docker build --build-arg VERSION=$(VERSION) -t hearthport:$(VERSION) .

run: build
	HEARTHPORT_DATA_DIR=./bin/data ./bin/hearthport

clean:
	rm -rf bin
