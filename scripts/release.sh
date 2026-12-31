#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-}"
PUBLISH=0
[ "${2:-}" = "--publish" ] && PUBLISH=1
KEY="${LANTERN_RELEASE_KEY:-$HOME/.config/lantern-release/release.key}"
REPO_SLUG="${LANTERN_RELEASE_REPO:-ianclemence/lantern}"
ARCHES="${LANTERN_RELEASE_ARCHES:-aarch64}"
NATIVE_ARCH="$(uname -m)"

die() { echo "release: $*" >&2; exit 1; }
note() { echo "== $*"; }

export PATH="$HOME/.cargo/bin:$PATH"

[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release.sh vMAJOR.MINOR.PATCH [--publish]"
cd "$(dirname "$0")/.."

[ -f "$KEY" ] || die "no signing key at $KEY (make one with: cargo run -p lantern-release -- keygen $KEY)"
[ -z "$(git status --porcelain)" ] || die "the working tree has uncommitted changes; a release is built from a commit"
command -v cargo >/dev/null || die "cargo is not on PATH"
command -v gh >/dev/null || die "the gh CLI is needed to publish"

NUM="${VERSION#v}"
grep -q "^## \[$NUM\]" CHANGELOG.md || die "CHANGELOG.md has no entry for $NUM"

CRATE_VER="$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)"
[ "$CRATE_VER" = "$NUM" ] || die "Cargo.toml says $CRATE_VER but you are releasing $NUM"

for arch in $ARCHES; do
  triple="${arch}-unknown-linux-gnu"
  rustup target list --installed 2>/dev/null | grep -qx "$triple" \
    || die "missing rust target $triple (rustup target add $triple)"
  if [ "$arch" != "$NATIVE_ARCH" ]; then
    command -v "${arch}-linux-gnu-gcc" >/dev/null \
      || die "missing cross linker for $arch (${arch}-linux-gnu-gcc); install gcc-${arch}-linux-gnu"
  fi
done

if [ "$PUBLISH" = 1 ]; then
  git fetch -q origin
  git merge-base --is-ancestor HEAD origin/"$(git branch --show-current)" || die "HEAD is not pushed; push it first, the tag must point at a commit users can fetch"
  if git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null; then
    [ "$(git rev-parse "$VERSION^{commit}")" = "$(git rev-parse HEAD)" ] || die "tag $VERSION exists but points at a different commit"
  fi
fi

if [ "${SKIP_TESTS:-0}" != 1 ]; then
  note "build and test"
  cargo build --workspace
  cargo test --workspace
fi

OUT="dist/$VERSION"
rm -rf "$OUT"
mkdir -p "$OUT"

note "build $VERSION"
FILES=()
for arch in $ARCHES; do
  triple="${arch}-unknown-linux-gnu"
  name="lantern-$VERSION-${arch}-linux-gnu"
  cargo build --release --bin lantern --target "$triple"
  cp "target/$triple/release/lantern" "$OUT/$name"
  chmod 755 "$OUT/$name"
  FILES+=("$OUT/$name")
  echo "   $name"
done

note "checksums and signature"
REL_TOOL="target/release/lantern-release"
cargo build --release -p lantern-release
note "software bill of materials"
"$REL_TOOL" sbom "$OUT/sbom.json" Cargo.lock
"$REL_TOOL" checksums "$OUT/checksums.txt" "${FILES[@]}"
"$REL_TOOL" sign "$KEY" "$OUT/checksums.txt"

note "verify exactly as 'lantern update' will"
PUB="$(sed -n '/EMBEDDED_RELEASE_KEYS/,/;/p' crates/lantern-cli/src/update.rs \
  | grep -oE '[0-9a-f]{64}' | head -1)"
[ -n "$PUB" ] || die "could not read the embedded release key"
"$REL_TOOL" verify "$OUT/checksums.txt" "$PUB" "${FILES[@]}" \
  || die "the signatures do not verify under the key built into lantern: wrong signing key?"

NATIVE_BIN="$OUT/lantern-$VERSION-$NATIVE_ARCH-linux-gnu"
if [ -x "$NATIVE_BIN" ] && [ "$(uname -s)" = Linux ]; then
  got="$("$NATIVE_BIN" --version | awk '{ print $2 }')"
  [ "$got" = "$NUM" ] || die "the built binary says $got, expected $NUM"
  echo "   lantern-$NATIVE_ARCH-linux-gnu reports $got"
fi

if [ "$PUBLISH" != 1 ]; then
  note "built and verified in $OUT (not published; add --publish)"
  exit 0
fi

note "publish $VERSION"
NOTES="$(mktemp)"
trap 'rm -f "$NOTES"' EXIT
sed -n "/^## \[$NUM\]/,/^## \[/p" CHANGELOG.md | sed '1d;$d' > "$NOTES"
[ -s "$NOTES" ] || die "the changelog entry for $NUM is empty"
git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null || git tag "$VERSION"
git push -q origin "$VERSION"
if [ "${PRERELEASE:-0}" = 1 ]; then CHANNEL=(--prerelease); else CHANNEL=(--latest); fi
gh release create "$VERSION" -R "$REPO_SLUG" --title "lantern $VERSION" "${CHANNEL[@]}" \
  --notes-file "$NOTES" "${FILES[@]}" "$OUT/sbom.json" "$OUT/checksums.txt" "$OUT/checksums.txt.sig"
echo "== published: https://github.com/$REPO_SLUG/releases/tag/$VERSION"

note "prune old release builds"
ls -1dt dist/v* 2>/dev/null | tail -n +3 | while read -r old; do
  [ "$old" = "$OUT" ] && continue
  echo "   removing $old"
  rm -rf "$old"
done

USE="$(df -P . | awk 'NR==2 {gsub("%","",$5); print $5}')"
if [ "${USE:-0}" -ge 85 ]; then
  echo "== disk at ${USE}%: clearing the cargo build cache"
  cargo clean || true
fi
