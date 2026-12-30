# SPDX-License-Identifier: Apache-2.0

CARGO ?= cargo
PYTHON ?= python3
SOAK_SECONDS ?= 60
FORMAT_PACKAGES = $(addprefix --package ,\
  zyri zyri-derive zyri-ipc zyri-netconf zyri-cli zyri-daemon)

.PHONY: check fmt lint unit-test integ-test binary-layout dependencies deny \
  benchmark soak packaging docs doc-serv

check: lint unit-test integ-test binary-layout dependencies deny

fmt:
	$(CARGO) fmt $(FORMAT_PACKAGES) -- --check
	$(CARGO) fmt --manifest-path integ_tests/Cargo.toml -- --check

lint: fmt
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy --manifest-path integ_tests/Cargo.toml --all-targets -- -D warnings

unit-test:
	$(CARGO) test --workspace --all-targets

integ-test:
	$(CARGO) build --workspace --bins
	cd integ_tests && RUST_TEST_THREADS=1 \
	  ZYRI_ZYRI_BIN=$(CURDIR)/target/debug/zyri \
	  ZYRI_ZYRID_BIN=$(CURDIR)/target/debug/zyrid \
	  $(CARGO) test -- --include-ignored --test-threads=1

binary-layout:
	$(PYTHON) scripts/check_binary_layout.py

dependencies:
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'
	$(PYTHON) scripts/check_dependencies.py

deny:
	$(CARGO) deny check bans licenses sources

benchmark:
	$(PYTHON) scripts/benchmark.py

soak:
	$(PYTHON) scripts/soak.py --duration $(SOAK_SECONDS) --apply

packaging: binary-layout

docs:
	mdbook build docs

doc-serv:
	mdbook serve --open docs
