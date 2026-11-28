# Lantern - build and measure on the target device.
#
# `make` builds the release binary and prints both on-disk and runtime
# footprint, because on this host the budget is the design.

CARGO  ?= cargo
BIN     = target/release/lantern
DIST    = dist/lantern

PREFIX  ?= /usr/local
DESTDIR ?=
RELEASE ?= v$(shell awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)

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
install: build
	@test -n "$(PREFIX)" || (echo "PREFIX is empty" >&2; exit 1)
	install -d "$(DESTDIR)$(PREFIX)/bin"
	@if [ -w "$(DESTDIR)$(PREFIX)/bin" ]; then \
		install -m 0755 $(BIN) "$(DESTDIR)$(PREFIX)/bin/lantern"; \
	else \
		sudo install -m 0755 $(BIN) "$(DESTDIR)$(PREFIX)/bin/lantern"; \
	fi
	@echo "installed $(DESTDIR)$(PREFIX)/bin/lantern"
	@"$(DESTDIR)$(PREFIX)/bin/lantern" --version || true

# User install: no root, ~/.local/bin, which is already on PATH on this device.
install-user: build
	install -d "$(HOME)/.local/bin"
	install -m 0755 $(BIN) "$(HOME)/.local/bin/lantern"
	@echo "installed $(HOME)/.local/bin/lantern"
	@"$(HOME)/.local/bin/lantern" --version || true

# Build, sign, verify and (with PUBLISH=1) publish a release.
release:
	scripts/release.sh $(RELEASE) $(if $(PUBLISH),--publish,)

clean:
	$(CARGO) clean
	rm -rf dist
