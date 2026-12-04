#!/bin/sh
# scripts/test-publish-immutability.sh — tests for immutable release publishing.
#
# Uses a fake `gh` stub on PATH to test:
#   - identical republish succeeds without upload (idempotent-skip)
#   - differing bytes are refused
#   - missing release creates new
#
# Usage: sh scripts/test-publish-immutability.sh

set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PUBLISH="$SCRIPT_DIR/publish-release.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"; }

WORK=$(mktemp -d /tmp/opencode/ghm-publish-test.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

# --- Create a fake artifacts directory ---
ARTIFACTS="$WORK/artifacts"
mkdir -p "$ARTIFACTS"
printf 'app-binary-bytes\n' > "$ARTIFACTS/goheishamon-mips-linux-softfloat"
printf '{"counter":2000001}\n' > "$ARTIFACTS/manifest-stable.json"
printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > "$ARTIFACTS/manifest-stable.json.sig"
printf 'sbom-data\n' > "$ARTIFACTS/sbom.json"
printf 'build-info\n' > "$ARTIFACTS/buildinfo"
printf 'release-info\n' > "$ARTIFACTS/release-info"
cat > "$ARTIFACTS/publish-map.txt" <<'EOF'
artifact=goheishamon-mips-linux-softfloat
manifest=manifest-stable.json
signature=manifest-stable.json.sig
latest_manifest=manifest-stable.json
latest_signature=manifest-stable.json.sig
EOF
# Generate SHA256SUMS
(cd "$ARTIFACTS" && sha256sum goheishamon-mips-linux-softfloat manifest-stable.json manifest-stable.json.sig sbom.json buildinfo release-info publish-map.txt > SHA256SUMS)

# --- Fake gh stub ---
# The stub records calls and simulates release view/download/create.
FAKE_BIN="$WORK/fake-bin"
mkdir -p "$FAKE_BIN"
GH_LOG="$WORK/gh.log"
EXISTING_DIR="$WORK/existing"

cat > "$FAKE_BIN/gh" <<GHEOF
#!/bin/sh
# Fake gh for publish-release.sh tests.
echo "\$*" >> "$GH_LOG"
case "\$1" in
    release)
        case "\$2" in
            view)
                # Return success if the existing dir has assets, failure otherwise.
                if [ -d "$EXISTING_DIR" ] && [ -f "$EXISTING_DIR/manifest-stable.json" ]; then
                    exit 0
                fi
                exit 1
                ;;
            download)
                # Copy existing assets to the --dir.
                dir=""
                for arg in "\$@"; do
                    case "\$prev" in
                        --dir) dir="\$arg" ;;
                    esac
                    prev="\$arg"
                done
                if [ -n "\$dir" ] && [ -d "$EXISTING_DIR" ]; then
                    cp "$EXISTING_DIR"/* "\$dir/" 2>/dev/null || true
                fi
                exit 0
                ;;
            create)
                shift 2
                printf '%s\n' "\$@" > "$GH_LOG.argv"
                echo "CREATED" >> "$GH_LOG.create"
                exit 0
                ;;
            edit)
                echo "EDITED" >> "$GH_LOG.edit"
                exit 0
                ;;
        esac
        ;;
esac
exit 0
GHEOF
chmod +x "$FAKE_BIN/gh"

run_publish() {
    PATH="$FAKE_BIN:$PATH" sh "$PUBLISH" "$@" 2>&1
}

# ---------------------------------------------------------------------------
printf '\n--- missing release creates new\n'
# ---------------------------------------------------------------------------
rm -rf "$EXISTING_DIR"
rm -f "$GH_LOG" "$GH_LOG.create"
notes_file="$WORK/release notes.md"
printf 'Release notes\n' > "$notes_file"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease --title 'GoHeishaMon 9.9.9 (stable)' --notes-file "$notes_file") || { bad "create failed: $out"; out=""; }
if echo "$out" | grep -q "Published"; then
    ok "missing release: created"
else
    bad "missing release: expected 'Published', got: $out"
fi
if [ -f "$GH_LOG.create" ]; then
    ok "missing release: gh release create was called"
else
    bad "missing release: gh release create was NOT called"
fi
for arg in --verify-tag --prerelease 'GoHeishaMon 9.9.9 (stable)' "$notes_file"; do
    if grep -Fxq -- "$arg" "$GH_LOG.argv"; then
        ok "create passes one argument: $arg"
    else
        bad "create loses or splits argument: $arg"
    fi
done

# ---------------------------------------------------------------------------
printf '\n--- identical republish is idempotent\n'
# ---------------------------------------------------------------------------
mkdir -p "$EXISTING_DIR"
cp "$ARTIFACTS"/* "$EXISTING_DIR/"
rm -f "$GH_LOG" "$GH_LOG.create" "$GH_LOG.edit"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease --title "Test") || { bad "idempotent failed: $out"; out=""; }
if echo "$out" | grep -q "idempotent-skip"; then
    ok "identical republish: idempotent-skip"
else
    bad "identical republish: expected 'idempotent-skip', got: $out"
fi
if [ -f "$GH_LOG.create" ]; then
    bad "identical republish: gh release create was called (should not be)"
else
    ok "identical republish: no upload occurred"
fi

# ---------------------------------------------------------------------------
printf '\n--- differing bytes are refused\n'
# ---------------------------------------------------------------------------
# Modify one byte in the existing release's app asset.
printf 'DIFFERENT-bytes\n' > "$EXISTING_DIR/goheishamon-mips-linux-softfloat"
rm -f "$GH_LOG.create"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease --title "Test" 2>&1) && { bad "differing bytes were allowed"; } || ok "differing bytes: refused"
if echo "$out" | grep -q "IMMUTABILITY VIOLATION"; then
    ok "differing bytes: says IMMUTABILITY VIOLATION"
else
    bad "differing bytes: expected IMMUTABILITY VIOLATION, got: $out"
fi
if echo "$out" | grep -q "Allocate a new version"; then
    ok "differing bytes: tells operator to allocate new version"
else
    bad "differing bytes: missing guidance message"
fi
if [ -f "$GH_LOG.create" ]; then
    bad "differing bytes: gh release create was called (should not be)"
else
    ok "differing bytes: no upload occurred"
fi

# ---------------------------------------------------------------------------
printf '\n--- differing signature is refused\n'
# ---------------------------------------------------------------------------
# Restore app, modify signature.
cp "$ARTIFACTS/goheishamon-mips-linux-softfloat" "$EXISTING_DIR/"
printf 'DIFFERENT-sig-bytes' > "$EXISTING_DIR/manifest-stable.json.sig"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease 2>&1) && { bad "differing signature was allowed"; } || ok "differing signature: refused"
echo "$out" | grep -q "IMMUTABILITY VIOLATION" && ok "differing signature: says IMMUTABILITY VIOLATION" || bad "differing signature: missing violation message"

# ---------------------------------------------------------------------------
printf '\n--- differing manifest is refused\n'
# ---------------------------------------------------------------------------
cp "$ARTIFACTS/manifest-stable.json.sig" "$EXISTING_DIR/"
printf '{"counter":9999999}\n' > "$EXISTING_DIR/manifest-stable.json"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease 2>&1) && { bad "differing manifest was allowed"; } || ok "differing manifest: refused"
echo "$out" | grep -q "IMMUTABILITY VIOLATION" && ok "differing manifest: says IMMUTABILITY VIOLATION" || bad "differing manifest: missing violation message"

# ---------------------------------------------------------------------------
printf '\n--- missing asset in existing release is refused\n'
# ---------------------------------------------------------------------------
cp "$ARTIFACTS/manifest-stable.json" "$EXISTING_DIR/"
rm -f "$EXISTING_DIR/sbom.json"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --prerelease 2>&1) && { bad "missing asset was allowed"; } || ok "missing asset in existing: refused"
echo "$out" | grep -q "IMMUTABILITY VIOLATION" && ok "missing asset: says IMMUTABILITY VIOLATION" || bad "missing asset: missing violation message"

# ---------------------------------------------------------------------------
printf '\n--- extra assets and stable metadata\n'
# ---------------------------------------------------------------------------
KIMG=openwrt-ar71xx-generic-cus531-16M-kernel.bin
RIMG=openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin
printf 'kernel-bytes\n' > "$ARTIFACTS/$KIMG"
printf 'rootfs-bytes\n' > "$ARTIFACTS/$RIMG"
EXTRA="$KIMG $RIMG"

# Create a new release with extra assets and --stable.
rm -rf "$EXISTING_DIR"
rm -f "$GH_LOG" "$GH_LOG.create" "$GH_LOG.argv"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --stable --extra-assets "$EXTRA" --title "Test") || { bad "stable create failed: $out"; out=""; }
echo "$out" | grep -q "Published" && ok "extra assets: create succeeds" || bad "extra assets: create failed: $out"
for f in $EXTRA; do
    if grep -Fxq -- "$f" "$GH_LOG.argv"; then
        ok "extra assets: create uploads $f"
    else
        bad "extra assets: create missing $f"
    fi
done
grep -Fxq -- "--latest" "$GH_LOG.argv" && ok "stable: create passes --latest" || bad "stable: create missing --latest"
if grep -Fxq -- "--prerelease" "$GH_LOG.argv"; then
    bad "stable: create must not pass --prerelease"
else
    ok "stable: create omits --prerelease"
fi

# Identical republish with extras stays idempotent and edits metadata to stable.
mkdir -p "$EXISTING_DIR"
cp "$ARTIFACTS"/* "$EXISTING_DIR/"
rm -f "$GH_LOG" "$GH_LOG.create" "$GH_LOG.edit"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --stable --extra-assets "$EXTRA" --title "Test") || { bad "stable idempotent failed: $out"; out=""; }
echo "$out" | grep -q "idempotent-skip" && ok "extra assets: identical republish idempotent" || bad "extra assets: expected idempotent-skip, got: $out"
[ -f "$GH_LOG.create" ] && bad "extra assets: idempotent republish uploaded" || ok "extra assets: idempotent republish did not upload"
grep -q 'release edit.*--prerelease=false --latest' "$GH_LOG" && ok "stable: edit flips prerelease=false and Latest" || bad "stable: edit metadata wrong: $(cat "$GH_LOG")"

# Differing extra asset bytes are refused.
printf 'DIFFERENT-kernel-bytes\n' > "$EXISTING_DIR/$KIMG"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --stable --extra-assets "$EXTRA" 2>&1) && { bad "differing extra asset was allowed"; } || ok "differing extra asset: refused"
echo "$out" | grep -q "IMMUTABILITY VIOLATION" && ok "differing extra asset: says IMMUTABILITY VIOLATION" || bad "differing extra asset: missing violation message"
echo "$out" | grep -q "$KIMG" && ok "differing extra asset: names the file" || bad "differing extra asset: does not name the file"

# Missing extra asset in the existing release is refused.
cp "$ARTIFACTS/$KIMG" "$EXISTING_DIR/"
rm -f "$EXISTING_DIR/$RIMG"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --stable --extra-assets "$EXTRA" 2>&1) && { bad "missing extra asset was allowed"; } || ok "missing extra asset in existing: refused"
echo "$out" | grep -q "IMMUTABILITY VIOLATION" && ok "missing extra asset: says IMMUTABILITY VIOLATION" || bad "missing extra asset: missing violation message"

# A named extra asset absent from the artifacts dir fails before any gh call.
rm -f "$GH_LOG.create"
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --extra-assets "no-such-file.bin" 2>&1) && { bad "missing local extra asset was allowed"; } || ok "missing local extra asset: refused"
echo "$out" | grep -q "extra asset not found" && ok "missing local extra asset: clear message" || bad "missing local extra asset: unclear message: $out"

# Path-like extra asset names are refused.
out=$(run_publish --tag v9.9.9 --artifacts "$ARTIFACTS" --repo test/repo --extra-assets "../evil.bin" 2>&1) && { bad "path-like extra asset was allowed"; } || ok "path-like extra asset: refused"

# ---------------------------------------------------------------------------
printf '\nRESULT: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
printf 'all publish-immutability checks passed\n'
