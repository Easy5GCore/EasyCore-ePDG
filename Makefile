APP=epdg
BIN_DIR=bin
CMD=./cmd/epdg
GOCACHE?=/tmp/vectorcore-epdg-gocache
GOMODCACHE?=/tmp/vectorcore-epdg-gomodcache
GOENV=GOCACHE=$(GOCACHE) GOMODCACHE=$(GOMODCACHE)
VERSION?=1.5.0
BUILD_DATE?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-X main.version=$(VERSION) -X main.buildDate=$(BUILD_DATE)

.PHONY: build generate tidy test clean install bundle

build: generate
	install -d $(BIN_DIR)
	$(GOENV) go build -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(APP) $(CMD)

generate:
	$(GOENV) go generate ./internal/gtpu/...

tidy:
	$(GOENV) go mod tidy

test:
	$(GOENV) go test ./...

clean:
	rm -rf $(BIN_DIR)
	find internal/gtpu -maxdepth 1 -name '*.o' -delete

install: build
	install -d /opt/vectorcore/epdg/bin
	install -d /etc/vectorcore/epdg
	install -d /var/log/vectorcore/epdg
	install -m 0755 $(BIN_DIR)/$(APP) /opt/vectorcore/epdg/bin/$(APP)

# bundle builds the offline release bundle (kit, images, API, controller, manifest) from a clean checkout:
# tools/make-bundle.sh --help. BUNDLE_ARGS passes its options, for example BUNDLE_ARGS="--sign-key KEY".
bundle:
	tools/make-bundle.sh $(BUNDLE_ARGS)
