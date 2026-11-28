# Lantern - build and measure on the target device.
#
# `make` builds the release binary and prints both on-disk and runtime
# footprint, because on this host the budget is the design.

CARGO  ?= cargo
BIN     = target/release/lantern
DIST    = dist/lantern

PREFIX  ?= /usr/local
DESTDIR ?=
RELEASE ?= v$(shell awk -F'"' '/^version = "/ { print $$2; exit }' Cargo.toml)
ARCH    ?= $(shell uname -m)
ASSET    = dist/$(RELEASE)/lantern-$(RELEASE)-$(ARCH)-linux-gnu

.PHONY: all build test clean size footprint doctor check install install-user release

all: build footprint

build:
	$(CARGO) build --release
	@echo
	@echo "== binary =="
	@ls -la $(BIN)
	@echo "== stripped size =="
	@du -h $(BIN) | cut -f1

# Unit + integration tests (no API spend: every test uses the scripted provider).
test:
	$(CARGO) test --workspace

# On-disk footprint of everything the build produced.
size: build
	@echo
	@echo "== build footprint =="
	@du -sh target target/release 2>/dev/null
	@du -sh dist 2>/dev/null || true
	@df -h / | tail -1

# Runtime footprint: resident memory and wall time of a full doctor run.
footprint: build
	@echo
	@echo "== runtime footprint (lantern doctor) =="
	@sh scripts/footprint.sh $(BIN) doctor

doctor: build
	$(BIN) doctor

# Fast feedback loop.
check:
	$(CARGO) check --workspace --all-targets

# System install: the binary lands in /usr/local/bin (kaya-canonical on this
# fleet). `sudo` is used only for the copy, never for a build.
# Install the *signed* release asset when this checkout has one, so
# `lantern verify` can prove the installed bytes. A local build is a fallback
# for development, and it says so.
install:
	@test -n "$(PREFIX)" || (echo "PREFIX is empty" >&2; exit 1)
	@install -d "$(DESTDIR)$(PREFIX)/bin"
	@if [ -f "$(ASSET)" ]; then \
		echo "installing signed $(ASSET)"; \
		if [ -w "$(DESTDIR)$(PREFIX)/bin" ]; then \
			install -m 0755 "$(ASSET)" "$(DESTDIR)$(PREFIX)/bin/lantern"; \
		else sudo install -m 0755 "$(ASSET)" "$(DESTDIR)$(PREFIX)/bin/lantern"; fi; \
	else \
		echo "no signed asset at $(ASSET): building a local binary"; \
		$(CARGO) build --release; \
		if [ -w "$(DESTDIR)$(PREFIX)/bin" ]; then \
			install -m 0755 $(BIN) "$(DESTDIR)$(PREFIX)/bin/lantern"; \
		else sudo install -m 0755 $(BIN) "$(DESTDIR)$(PREFIX)/bin/lantern"; fi; \
		echo "note: a local build is not the signed release; run 'lantern update --force' to install the published artifact"; \
	fi
	@echo "installed $(DESTDIR)$(PREFIX)/bin/lantern"
	@"$(DESTDIR)$(PREFIX)/bin/lantern" --version || true

# User install: no root, ~/.local/bin, which is already on PATH on this device.
install-user:
	install -d "$(HOME)/.local/bin"
	@if [ -f "$(ASSET)" ]; then src="$(ASSET)"; else $(CARGO) build --release; src="$(BIN)"; fi; \
		install -m 0755 "$$src" "$(HOME)/.local/bin/lantern"
	@echo "installed $(HOME)/.local/bin/lantern"
	@"$(HOME)/.local/bin/lantern" --version || true

# Build, sign, verify and (with PUBLISH=1) publish a release.
release:
	scripts/release.sh $(RELEASE) $(if $(PUBLISH),--publish,)

clean:
	$(CARGO) clean
	rm -rf dist
