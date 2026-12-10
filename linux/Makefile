GO ?= /usr/local/go/bin/go
LLVM_BIN ?= /opt/homebrew/opt/llvm/bin

.PHONY: generate test build-linux clean

generate:
	PATH="$(LLVM_BIN):$$PATH" $(GO) generate ./internal/ebpf

test:
	$(GO) test -v ./...

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o dist/freesnitch ./cmd/freesnitch

clean:
	rm -rf dist
