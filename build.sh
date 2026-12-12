#!/usr/bin/env bash
# Joins source files, in a fixed order, into ONE .asm file for MARS.
# Usage: ./build.sh demo-stub | demo-real | demo-vault | test_wipe | test_aes
# demo-stub: uses Person B's fake AES.  demo-real: uses src/aes.asm (Person A).
# Order matters: data first, then the file with `main`, then the rest,
# so the first code instruction is always main.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
join() {
  local out="$1"; shift
  : > "$out"
  for f in "$@"; do
    [ -f "$f" ] || { echo "missing file: $f" >&2; exit 1; }
    printf '# ---- %s ----\n' "$f" >> "$out"
    cat "$f" >> "$out"
    printf '\n' >> "$out"
  done
  python3 tools/check_labels.py "$out"
  echo "wrote $out"
}
case "${1:-}" in
  demo-stub) join build/demo_stub.asm src/data.asm src/main.asm src/util.asm src/stub/aes_stub.asm ;;
  demo-real) join build/demo_real.asm src/data.asm src/main.asm src/util.asm src/aes.asm ;;
  demo-vault) join build/demo_vault.asm src/data.asm src/vault_demo.asm src/util.asm src/aes.asm ;;
  test_wipe) join build/test_wipe.asm src/data.asm tests/test_wipe.asm src/util.asm ;;
  test_aes)  join build/test_aes.asm  src/data.asm tests/test_aes.asm src/aes.asm src/util.asm ;;
  *) echo "usage: $0 demo-stub|demo-real|demo-vault|test_wipe|test_aes" >&2; exit 2 ;;
esac
