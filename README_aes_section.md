# AES engine (Person A half)

AES-256 block encryption in MIPS assembly for MARS. This is one half of a two-person CS 240 project (an AES-256 password vault). The other half (input, staging buffer, timer, wipe, CTR mode, vault, menu, demo) is written by Johann Avenido and lives in its own files.

## Files

| File | Purpose |
| --- | --- |
| `src/aes.asm` | `key_expansion` (AES-256), `aes_encrypt_block`, `key_expansion_nk` (AES-128 or AES-256), and the round helpers |
| `src/aes_tables.asm` | `sbox` and `rcon` tables (generated from the GF(2^8) definition, see Sources) |
| `tests/test_aes.asm` | 16 checks (11 known-answer encryptions plus 5 targeted checks) |
| `build_test_aes.sh` | Joins test, engine and tables into one file for MARS |
| `docs/test_results_aes.txt` | Output of the last test run |

## Interface

| Function | Inputs | Result |
| --- | --- | --- |
| `key_expansion` | `$a0` = 32-byte key address, `$a1` = `round_keys` address (240 bytes) | `round_keys` filled |
| `aes_encrypt_block` | `$a0` = 16-byte state address, `$a1` = `round_keys` address | state encrypted in place |

Run `key_expansion` before `aes_encrypt_block`. Needs labels `sbox` and `rcon` (from `src/aes_tables.asm`).

## Running the tests

MARS assembles one file at a time, so the test, engine and tables are joined first.

- Command line (Mars.jar in the same folder): `./build_test_aes.sh run`
- MARS GUI: run `./build_test_aes.sh` to create `build/test_aes_full.asm`, open it in MARS, press Assemble (F3), then Run (F5). The results print in the Run I/O pane.

MARS warns "out-of-range for a signed value" for table bytes above 0x7f. The warnings are harmless.

## Test results (16 of 16 pass)

| # | Type | What is checked | Why |
| --- | --- | --- | --- |
| 1 | edge | `xtime` on 0x00, 0x01, 0x57, 0xae, 0x80, 0xff | zero, smallest value, both sides of the reduction step, largest byte |
| 2 | normal | AES-128, FIPS-197 C.1 | official vector, first checkpoint |
| 3 | normal | AES-256, FIPS-197 C.3 | official vector, the cipher the project uses |
| 4 | edge | AES-128, all-zero key and plaintext | degenerate input |
| 5 | edge | AES-256, all-zero key and plaintext | degenerate input |
| 6 | edge | AES-256, all-0xff key and plaintext | opposite extreme |
| 7 | edge | AES-256, sequential key, all-zero plaintext | plaintext with no structure |
| 8 | edge | AES-256, plaintext differs from C.3 by one bit | output must change completely, matches reference |
| 9 | normal | AES-256, random key and plaintext #1 | general case |
| 10 | normal | AES-256, random key and plaintext #2 | general case |
| 11 | normal | AES-128, random key and plaintext | general case |
| 12 | edge | AES-128 right after AES-256 in the same buffer | round count switches back, stale round keys overwritten |
| 13 | normal | AES-256 last round key vs reference key schedule | checks key expansion directly |
| 14 | edge | same block encrypted twice gives same ciphertext | no hidden state between calls |
| 15 | edge | state and round keys at odd (unaligned) addresses | byte-only memory access |
| 16 | edge | `$s0-$s7` and `$sp` unchanged after both calls | calling convention |

Expected values for tests 2 and 3 come from FIPS-197. The expected values for the others were computed with an independent AES library. As a check that the tests can fail, changing one S-box byte or the reduction constant in `xtime` makes them report failures (7 of 16 and 3 of 16 passing).

## Sources and acknowledgements

- NIST FIPS-197, Advanced Encryption Standard (algorithm, test vectors C.1 and C.3)
- MARS MIPS simulator 4.5 (Missouri State University)
- PyCryptodome, used only on a development machine to compute and cross-check expected ciphertexts and the S-box
- Claude (Anthropic) was used as an AI assistant to help write and test this code, per the project workflow. Confirm this line against the course's AI policy before submitting.

## Limitations

Educational implementation. Encrypt direction only (enough for CTR mode). Table lookups depend on secret data, so there is no side-channel protection.
