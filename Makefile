.PHONY: build test check install clean

BIN_DIR := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/stopbar ./cmd/stopbar

test:
	go vet ./...
	go test -v -race -count=1 ./...

check: build test

install: build
	install -m 0755 $(BIN_DIR)/stopbar /usr/local/bin/stopbar

clean:
	rm -rf $(BIN_DIR)
