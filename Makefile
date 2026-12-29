GOTOOLCHAIN ?= local
BIN_DIR ?= ./bin

.PHONY: all build test vet fmt demo clean

all: build

build:
	@mkdir -p $(BIN_DIR)
	GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o $(BIN_DIR)/coordinator ./cmd/coordinator
	GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o $(BIN_DIR)/storagenode ./cmd/storagenode
	GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o $(BIN_DIR)/client ./cmd/client

test:
	GOTOOLCHAIN=$(GOTOOLCHAIN) go test -race -v ./internal/...

vet:
	GOTOOLCHAIN=$(GOTOOLCHAIN) go vet ./...

fmt:
	gofmt -s -w .

demo:
	./scripts/demo.sh

clean:
	rm -rf $(BIN_DIR)
