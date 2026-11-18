# Select the custom backend for newer getrandom versions on bare Wasm.
# getrandom 0.2 uses its separate registration macro.
WASM_RUSTFLAGS := --cfg=getrandom_backend="custom"

.PHONY: lint fix test build-wasm build-wasm64 build-did bindings

lint:
	@cargo fmt --all -- --check
	@cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

fix:
	@cargo clippy --fix --workspace --tests

test:
	@cargo test --locked --workspace --all-features -- --nocapture

build-wasm:
	@RUSTFLAGS='$(WASM_RUSTFLAGS)' cargo build --locked --release --target wasm32-unknown-unknown -p ic_cose_canister -p ic_wasm_canister

build-wasm64:
	@RUSTFLAGS='$(WASM_RUSTFLAGS)' cargo +nightly build --locked -Z build-std=std,panic_abort --target wasm64-unknown-unknown --release -p ic_cose_canister -p ic_wasm_canister

# cargo install candid-extractor
# Depends on build-wasm: the .did is extracted from the built modules, so
# generating it from stale artifacts would silently commit a stale interface.
build-did: build-wasm
	python3 scripts/generate-bindings.py --extract

bindings:
	python3 scripts/generate-bindings.py
