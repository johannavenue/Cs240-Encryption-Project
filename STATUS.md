# STATUS.md

## 2026-12-06 (Person B)
- Drafted CONTRACT.md v0 (needs A's agreement) and src/data.asm.
- Done by B (not yet run in MARS): util.asm (read_message, pad_block, copy_bytes, print_hex, wait_seconds, wipe), main.asm prototype demo, stub AES, tests/test_wipe.asm.
- `./build.sh demo-stub` and `./build.sh test_wipe` pass the label check. NOT yet assembled or run in MARS.
- A to do: fill sbox and rcon in src/data.asm from FIPS-197; write src/aes.asm and tests/test_aes.asm; then `./build.sh demo-real`.
- Open: assignment prompt, rubric, deadline and course AI policy are not yet pasted into the shared context.
