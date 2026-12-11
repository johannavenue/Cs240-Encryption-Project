#!/usr/bin/env bash
# Joins the test, the AES engine and the AES tables into one file for MARS.
# The test file goes FIRST so its `main` is the first code MARS sees.
# Usage:  ./build_test_aes.sh            builds build/test_aes_full.asm
#         ./build_test_aes.sh run        builds, then runs headless (needs Mars.jar next to this script)
set -e
cd "$(dirname "$0")"
mkdir -p build
cat tests/test_aes.asm src/aes.asm src/aes_tables.asm > build/test_aes_full.asm
echo "Built build/test_aes_full.asm"
if [ "$1" = "run" ]; then
    # MARS warns about .byte values above 0x7f ("out-of-range for a signed value").
    # They are harmless (the byte is stored correctly), so they are filtered here.
    java -jar Mars.jar nc build/test_aes_full.asm 2>&1 | grep -v "out-of-range for a signed value" || true
fi
