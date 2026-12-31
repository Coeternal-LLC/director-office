CARGO_TARGET_DIR ?= $(CURDIR)/rust/target
export CARGO_TARGET_DIR := $(abspath $(CARGO_TARGET_DIR))
BIN := $(CURDIR)/target/bin
CORE := $(CARGO_TARGET_DIR)/release/office-core
CARGO_FLAGS := --manifest-path rust/Cargo.toml --release --locked

.PHONY: build core test check-gateway check-l4

build: core
	mkdir -p "$(BIN)"
	cp "$(CORE)" "$(BIN)/office-core"
	go build -trimpath -o "$(BIN)/director-office" ./cmd/director-office
	go build -trimpath -o "$(BIN)/" ./cmd/verify ./cmd/deadlines ./cmd/support-draft ./cmd/grant-check ./cmd/office-check

core:
	cargo build $(CARGO_FLAGS)

test: core
	cargo test $(CARGO_FLAGS)
	go vet ./...
	OFFICE_CORE="$(CORE)" go test -count=1 -timeout 30m ./...

check-l4:
	test -x "$(L4_BIN)"
	L4_BIN="$(L4_BIN)" cargo test $(CARGO_FLAGS) --lib l4:: -- --include-ignored

check-gateway: build
	test -x "$(CADDY)"
	for mode in '' --manager --lost-manager --withdraw; do \
		CADDY="$(CADDY)" python3 -B tests/gateway/replay.py $$mode || exit 1; \
	done

.PHONY: review
review:
	python3 tools/review.py
