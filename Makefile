# Fetchy Makefile

# Binary name
BINARY := fetchy

# Module path from go.mod
MODULE := $(shell awk '/^module /{print $$2; exit}' go.mod)

# Version info for development builds. The git tag is the source of truth.
# L-11: these are interpolated into -ldflags; check-version validates them
# via env, not make expansion.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
# Expand once so every reference (and every target) sees the same values.
VERSION := $(VERSION)
COMMIT := $(COMMIT)
BUILD_DATE := $(BUILD_DATE)
export VERSION COMMIT BUILD_DATE

# Linker flags for version injection (-ldflags stays quoted at the go build site)
LDFLAGS := -X $(MODULE)/pkg/version.Version=$(VERSION) \
           -X $(MODULE)/pkg/version.Commit=$(COMMIT) \
           -X $(MODULE)/pkg/version.BuildDate=$(BUILD_DATE)

# Go commands
GO := go
GOFLAGS := -v

# Coverage output
COVERAGE_FILE := coverage.out

.PHONY: build test test-cover test-integration test-race test-cross test-all fuzz-sec clean lint install build-all build-for iso iso-inject agents-run check-version

check-version:
	@bash -c '[[ "$$VERSION" =~ ^[A-Za-z0-9._+-]+$$ ]]' || { echo "invalid VERSION"; exit 1; }
	@bash -c '[[ "$$COMMIT" =~ ^[A-Za-z0-9._+-]+$$ ]]' || { echo "invalid COMMIT"; exit 1; }
	@bash -c '[[ "$$BUILD_DATE" =~ ^[A-Za-z0-9.:_+-]+$$ ]]' || { echo "invalid BUILD_DATE"; exit 1; }

# Cross-compilation targets
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

# Default target
build: check-version
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/fetchy

# Build for all platforms
build-all: check-version
	@mkdir -p dist
	@for platform in $(PLATFORMS); do \
		os=$$(echo $$platform | cut -d/ -f1); \
		arch=$$(echo $$platform | cut -d/ -f2); \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		output="dist/$(BINARY)-$$os-$$arch$$ext"; \
		echo "Building $$output..."; \
		GOOS=$$os GOARCH=$$arch $(GO) build -ldflags "$(LDFLAGS)" -o $$output ./cmd/fetchy || exit 1; \
	done
	@echo "All builds complete in dist/"

# Build for a specific platform: make build-for OS=linux ARCH=arm64
build-for: check-version
	@mkdir -p dist
	$(eval EXT := $(if $(filter windows,$(OS)),.exe,))
	GOOS=$(OS) GOARCH=$(ARCH) $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-$(OS)-$(ARCH)$(EXT) ./cmd/fetchy

test:
	$(GO) test -v ./...

test-cover:
	$(GO) test -v -coverprofile=$(COVERAGE_FILE) ./...
	$(GO) tool cover -func=$(COVERAGE_FILE)

test-integration:
	$(GO) test -tags=integration -v -timeout 180s ./internal/integration/...

# Race on the packages that grew running counters in 1.3.8.
test-race:
	$(GO) test -race -count=1 ./internal/sender ./internal/receiver ./internal/state ./internal/cli

# Compile tests for Windows and macOS (do not run them on Linux).
test-cross:
	@for os in windows darwin; do \
	  for pkg in state sender receiver walker i18n redirect depot manifest protocol getter nosleep; do \
	    echo "GOOS=$$os go test -c ./internal/$$pkg"; \
	    GOOS=$$os GOARCH=amd64 $(GO) test -c -o /tmp/fetchy-test-$$os-$$pkg ./internal/$$pkg || exit 1; \
	    rm -f /tmp/fetchy-test-$$os-$$pkg /tmp/fetchy-test-$$os-$$pkg.exe; \
	  done; \
	done
	@# Build-tagged preallocation, lock and sync files on the other targets.
	@for t in darwin/arm64 windows/arm64 freebsd/amd64; do \
	  echo "GOOS=$${t%/*} GOARCH=$${t#*/} go vet ./internal/receiver ./internal/state"; \
	  GOOS=$${t%/*} GOARCH=$${t#*/} $(GO) vet ./internal/receiver ./internal/state || exit 1; \
	done
	@echo "cross test compile ok"

test-all: test test-integration test-race

# go test -fuzz allows one package and one Fuzz func per invocation.
fuzz-sec:
	@for spec in \
		"./internal/protocol FuzzDecode" \
		"./internal/protocol FuzzDecodeFrameAll" \
		"./internal/manifest FuzzFromJSONValidate" \
		"./internal/state FuzzParseBitfield" \
		"./internal/transport FuzzReadPrefixed" \
		"./internal/recover/ntfs FuzzParseBootSector" \
		"./internal/recover/ntfs FuzzParseMFTEntry" \
		"./internal/relay FuzzParseClientHello" \
		"./internal/relaytoken FuzzParseBytes"; do \
		set -- $$spec; \
		echo "==> $$1 $$2"; \
		$(GO) test $$1 -fuzz=^$$2$$ -fuzztime=20s || exit 1; \
	done

clean:
	rm -f $(BINARY)
	rm -f $(COVERAGE_FILE)
	rm -rf dist/

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed, skipping"; \
	fi

# ISO targets
# SHA-256 of antiX-23-net_x64-net.iso as published beside it on SourceForge
# (antiX-23-net_x64-net.iso.sha256). build-iso.sh refuses an unpinned base.
ANTIX_SHA256 ?= f6a4ca0728c4d4f41ef4ded86cb22c39a06dc0b9d306d714eee8c872e10e3927
export ANTIX_SHA256

iso: check-version
	@echo "Building Linux binary for ISO..."
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build \
		-ldflags "$(LDFLAGS) -s -w" \
		-o dist/$(BINARY)-linux-amd64 ./cmd/fetchy
	@echo "Building ISO..."
	./scripts/build-iso.sh --binary dist/$(BINARY)-linux-amd64 --output dist/$(BINARY)-live.iso

iso-inject: check-version
	@test -n "$(INPUT_ISO)" && test -n "$(SHA256)" || (echo "Usage: make iso-inject INPUT_ISO=<path.iso> SHA256=<hex>"; exit 1)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build \
		-ldflags "$(LDFLAGS) -s -w" \
		-o dist/$(BINARY)-linux-amd64 ./cmd/fetchy
	./scripts/inject-into-iso.sh \
		--input $(INPUT_ISO) \
		--binary dist/$(BINARY)-linux-amd64 \
		--output dist/$(BINARY)-injected.iso \
		--sha256 $(SHA256)

install: check-version
	$(GO) install -ldflags "$(LDFLAGS)" ./cmd/fetchy

agents-run:
	cd langgraph && pip install -r requirements.txt && python3 langgraph_setup.py
