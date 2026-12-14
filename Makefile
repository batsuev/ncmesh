CORE := parts/mesh/shared/mesh

.PHONY: build release fmt lint test test-c check

build:
	cargo build --workspace --locked

release:
	cargo build --release --locked -p mesh-node -p mesh-relay -p mesh-test

fmt:
	cargo fmt --all

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: build
	cargo test --workspace --locked
	cargo run --locked -p mesh-test -- --scenario subprocess-e2e
	node --test parts/mesh/bindings/node/test.mjs

test-c:
	cargo build --locked -p mesh
	$(MAKE) -C $(CORE) test-asan CC=clang

check: lint test test-c
