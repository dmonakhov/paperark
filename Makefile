BIN     := paperark
GO      := go
GOFLAGS := -trimpath -mod=vendor
LDFLAGS := -s -w
CC      := cc
CFLAGS  := -ansi -pedantic -Wall -O2
DIST    := dist
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

build: $(BIN) arkrec

$(BIN):
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/paperark

arkrec: ref/arkrec.c
	$(CC) $(CFLAGS) -o arkrec ref/arkrec.c

test:
	$(GO) test -mod=vendor ./...

check: test
	$(GO) vet ./internal/... ./cmd/...
	@bad=$$(gofmt -l . | grep -v '^vendor/' || true); \
	if [ -n "$$bad" ]; then echo "gofmt needed: $$bad"; exit 1; fi

release:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "  $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' \
			-o $(DIST)/$(BIN)-$$os-$$arch$$ext ./cmd/paperark || exit 1; \
	done

rig:
	$(GO) run $(GOFLAGS) ./testrig > docs/RIG-RESULTS.md
	@echo "wrote docs/RIG-RESULTS.md"

clean:
	rm -f $(BIN) arkrec
	rm -rf $(DIST)

.PHONY: build test check release rig clean $(BIN)
