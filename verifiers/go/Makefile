# Go verifier for the TRUST-LAYER P1 shared vectors (../../vectors/trust).
# Standard library only. Keep parallelism low on shared boxes.
GO ?= go
GOFLAGS_TEST ?= -p 2

.PHONY: test vet build
test: vet
	GOMAXPROCS=$${GOMAXPROCS:-4} $(GO) test $(GOFLAGS_TEST) -count=1 ./...

vet:
	$(GO) vet ./...

build:
	$(GO) build -o bin/ward-verify-go ./cmd/ward-verify-go
