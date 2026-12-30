CORE := src/shared/mesh
GO_MODULES := python3 tools/go-workspace.py
GO_LIVE = NCMESH_PYTHON="$(CURDIR)/target/python-test/bin/python" \
          NCMESH_RELAY="$(CURDIR)/target/debug/mesh-relay" \
          NCMESH_NODE="$(CURDIR)/target/debug/mesh-node"

.PHONY: build release fmt lint test test-browser test-python test-c test-go test-go-parity test-wasm browser voice voice-app test-voice protobuf-go check

build:
	cargo build --workspace --locked

release:
	cargo build --release --locked -p mesh-node -p mesh-relay -p mesh-test

fmt:
	gofmt -w src
	cargo fmt --all
	clang-format -i protobufs/mesh/*.proto

.PHONY: check-awslc
check-awslc:
	@version="$$(sed -n 's/^aws-lc-sys *= *"=\([^"]*\)".*/\1/p' Cargo.toml)"; \
		test -n "$$version" && \
		grep -Fq "const AWSLC_RELEASE: &str = \"aws-lc-sys-$$version\";" $(CORE)/build.rs && \
		grep '^AWSLC_SRC ' $(CORE)/Makefile | grep -Fq "/aws-lc-sys-$$version/aws-lc" || \
		{ echo "Sync build.rs and $(CORE)/Makefile with the exact aws-lc-sys version in Cargo.toml"; exit 1; }

lint: check-protobuf check-awslc
	@files="$$(gofmt -l src)" && { test -z "$$files" || { echo "$$files"; exit 1; }; }
	CGO_ENABLED=0 $(GO_MODULES) go vet ./...
	$(GO_MODULES) env GOWORK=off go mod tidy -diff
	clang-format --dry-run -Werror protobufs/mesh/*.proto
	python3 -BS src/sim/python/test_wire.py
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: build test-python test-go
	cargo test --workspace --locked
	cargo run --locked -p mesh-test -- --scenario subprocess-e2e
	# Use the addon built above even if an older release is installed locally.
	MESH_NAPI_PATH="$(firstword $(wildcard target/debug/libmesh_napi.so target/debug/libmesh_napi.dylib target/debug/mesh_napi.dll))" node --test src/bindings/node/test.mjs
	$(MAKE) test-browser

# Skips the browser part if neither Chrome nor Firefox is installed.
test-browser:
	cargo build --locked -p mesh-relay
	node --test src/bindings/browser/test.mjs

# The npm package of the browser peer, in target/browser. Needs clang with the
# wasm32 target, which Apple's clang lacks, and the Rust wasm32 target.
BINDGEN = $(shell awk '/^name = "wasm-bindgen"$$/ { getline; gsub(/"/, "", $$3); print $$3 }' Cargo.lock)
WASM_RUSTFLAGS = --remap-path-prefix=$(or $(CARGO_HOME),$(HOME)/.cargo)/registry/src=/deps \
	--remap-path-prefix=$(or $(RUSTUP_HOME),$(HOME)/.rustup)=/rustup --remap-path-prefix=$(CURDIR)=/ncmesh
browser:
	RUSTFLAGS="$(WASM_RUSTFLAGS)" cargo build --locked --profile wasm --target wasm32-unknown-unknown -p mesh-wasm
	@target/tools/bin/wasm-bindgen --version 2>/dev/null | grep -qxF "wasm-bindgen $(BINDGEN)" || \
		cargo install --locked --root target/tools --version $(BINDGEN) wasm-bindgen-cli
	rm -rf target/browser
	target/tools/bin/wasm-bindgen --target web --no-typescript --out-name ncmesh --out-dir target/browser \
		target/wasm32-unknown-unknown/wasm/mesh_wasm.wasm
	cp LICENSE $(addprefix src/bindings/browser/,package.json README.md peer.mjs peer.d.mts webrtc-relay.mjs webrtc-relay.d.mts ws-relay.mjs ws-relay.d.mts) target/browser/

# Single self-contained HTML page for browser voice rooms, in target/voice.
voice: browser
	node examples/browser-voice/build-single.mjs --out target/voice/ncmesh-voice.html

# Multi-file PWA static web app (.js + raw .wasm), in target/voice-app.
voice-app: browser
	node examples/browser-voice/build-webapp.mjs --out target/voice-app

test-voice: voice voice-app
	node --test examples/browser-voice/voice.test.mjs

# The C suite on the WebAssembly crypto backend, then the browser peer against
# native peers.
test-wasm: browser
	$(MAKE) -C $(CORE) test-wasm
	MESH_WASM_CRYPTO="$(CURDIR)/$(CORE)/build/wasm/crypto_parity.wasm" cargo test --locked -p ncmesh --test crypto_parity -- --ignored
	cargo clippy --locked --target wasm32-unknown-unknown -p ncmesh -p mesh-wasm -- -D warnings
	cargo build --locked -p mesh-relay -p mesh-napi
	node --test src/bindings/browser/peer.test.mjs

test-python:
	# Rebuild the test venv if the Rust target cache restored a partial copy.
	python3 -m venv --clear target/python-test
	target/python-test/bin/python -m pip install --disable-pip-version-check --no-deps --force-reinstall ./src/bindings/python
	target/python-test/bin/python -m unittest discover -s src/bindings/python/tests -v

test-c:
	cargo build --locked -p ncmesh
	$(MAKE) -C $(CORE) test-asan CC=clang

test-go: build test-python
	$(GO_LIVE) CGO_ENABLED=0 $(GO_MODULES) go test -count=1 ./...

# Only the differential tests link the reference implementation.
test-go-parity:
	cargo build --locked -p ncmesh
	$(MAKE) -C $(CORE) build/libmesh.a
	CGO_ENABLED=1 $(GO_MODULES) go test -race -tags mesh_c_test -count=1 ./...

protobuf-go: check-protobuf
	CGO_ENABLED=0 $(GO_MODULES) go generate ./...

check: lint test test-c test-go-parity test-wasm

GREMLIN_DIR ?= ../gremlin.c
GREMLIN_REV := e24fa7e098a76e75f40418eea040a7284cfdb7d7
GREMLIN_BUILD ?= target/gremlin
GREMLIN_PY_DIR ?= ../gremlin_py
.PHONY: protobuf
protobuf: check-protobuf
	@test "$$(git -C $(GREMLIN_DIR) rev-parse HEAD)" = "$(GREMLIN_REV)" || { echo "Set GREMLIN_DIR to gremlin.c at $(GREMLIN_REV)"; exit 1; }
	cmake -S $(GREMLIN_DIR) -B $(GREMLIN_BUILD) -G Ninja
	cmake --build $(GREMLIN_BUILD) --target gremlinc-gen
	$(GREMLIN_BUILD)/gremlinc-gen/gremlinc-gen -R protobufs/mesh -o $(CORE)/gremlin session.proto relay.proto control.proto packet.proto
	cp $(GREMLIN_DIR)/runtime/include/gremlin.h $(CORE)/gremlin/
	python3 tools/gremlin-bindings.py
	rustfmt --edition 2024 $(CORE)/rust/protobuf/generated.rs

.PHONY: protobuf-py
protobuf-py: check-protobuf
	python3 tools/gremlin-python.py "$(GREMLIN_PY_DIR)"

.PHONY: check-protobuf
check-protobuf:
	@python3 tools/check-protobuf.py

# Run the pinned Gremlin proof drivers on copies. They write temporary
# translation units alongside the header they check.
.PHONY: prove-protobuf
prove-protobuf: check-protobuf
	@test "$$(git -C $(GREMLIN_DIR) rev-parse HEAD)" = "$(GREMLIN_REV)"
	@mkdir -p target/gremlin-wp
	@cp $(CORE)/gremlin/*.h target/gremlin-wp/
	@set -e; for schema in packet session relay control; do \
		if [ "$$schema" = packet ]; then side=reader; else side=writer; fi; \
		cmake -DFRAMAC="$$(command -v frama-c)" \
			-DHEADER="$(CURDIR)/target/gremlin-wp/$$schema.pb.h" \
			-DRUNTIME_INCLUDE="$(CURDIR)/target/gremlin-wp" \
			-DREPORT="$(CURDIR)/target/gremlin-wp/$$schema-$$side.json" \
			-P $(GREMLIN_DIR)/integration-test/verify/verify_$$side.cmake; \
	done

.PHONY: test-sim
test-sim:
	./src/sim/run_isolated.sh
