CARGO ?= cargo

.PHONY: all build test test-all test-integration check fmt fmt-check clippy docs docs-check fuzz-smoke fuzz-build clean help

all: build

help:
	@printf '%s\n' \
		'Targets:' \
		'  build             cargo build --release --locked --features crypto,iscsi,tls' \
		'  test              cargo test --locked' \
		'  test-all          cargo test --locked --all-features' \
		'  test-integration  cargo test --locked --test integration' \
		'  fmt               cargo fmt --all' \
		'  fmt-check         cargo fmt --all --check' \
		'  clippy            cargo clippy --all-targets --all-features --locked -- -D warnings' \
		'  docs              regenerate docs/CLI.md' \
		'  docs-check        verify docs/CLI.md is up to date' \
		'  check             fmt-check clippy test test-all docs-check' \
		'  fuzz-smoke        cargo test --locked --test fuzz_smoke' \
		'  fuzz-build        cargo check --manifest-path fuzz/Cargo.toml --bins' \
		'  clean             cargo clean'

build:
	$(CARGO) build --release --locked --features crypto,iscsi,tls

test:
	$(CARGO) test --locked

test-all:
	$(CARGO) test --locked --all-features

test-integration:
	$(CARGO) test --locked --test integration

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all --check

clippy:
	$(CARGO) clippy --all-targets --all-features --locked -- -D warnings

docs:
	./scripts/gen-docs.sh
	./scripts/gen-deps.py

docs-check:
	@tmp=$$(mktemp "$${TMPDIR:-/tmp}/buse-docs-check.XXXXXX"); \
	if ! ./scripts/gen-docs.sh "$$tmp" >/dev/null; then \
		rm -f "$$tmp"; exit 1; \
	fi; \
	if ! cmp -s "$$tmp" docs/CLI.md; then \
		rm -f "$$tmp"; \
		echo "docs/CLI.md is out of date; run 'make docs' and commit the result" >&2; \
		exit 1; \
	fi; \
	if ! ./scripts/gen-deps.py "$$tmp" >/dev/null; then \
		rm -f "$$tmp"; exit 1; \
	fi; \
	if ! cmp -s "$$tmp" docs/DEPENDENCIES.md; then \
		rm -f "$$tmp"; \
		echo "docs/DEPENDENCIES.md is out of date; run 'make docs' and commit the result" >&2; \
		exit 1; \
	fi; \
	rm -f "$$tmp"; \
	echo "docs/CLI.md and docs/DEPENDENCIES.md are up to date"

check: fmt-check clippy test test-all docs-check

fuzz-smoke:
	$(CARGO) test --locked --test fuzz_smoke

fuzz-build:
	$(CARGO) check --manifest-path fuzz/Cargo.toml --bins

clean:
	$(CARGO) clean
