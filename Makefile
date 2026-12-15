BINARY  := licensemap
PKG     := ./cmd/licensemap
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
DEMO    := -gomodcache testdata/gomodcache testdata/demo

.PHONY: all build test race lint fmt vet demo demo-check sbom clean

all: fmt vet lint test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -l -w .

vet:
	go vet ./...

demo: build
	./bin/$(BINARY) serve -token demo $(DEMO)

demo-check: build
	./bin/$(BINARY) check $(DEMO)

sbom: build
	./bin/$(BINARY) sbom -format spdx -o bin/demo.spdx.json $(DEMO)
	./bin/$(BINARY) sbom -format cyclonedx -o bin/demo.cdx.json $(DEMO)

clean:
	rm -rf bin dist
