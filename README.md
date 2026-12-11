# Cs240-Encryption-Project

# Keeping Secrets Out of Memory: AES-256 in MIPS Assembly

CS 240 Final Project I (concept, specification, small prototype). Written in MIPS assembly and run in the MARS simulator.

## What this project does

Sensitive data is most exposed while it sits in memory as readable text. This project simulates one way to shorten that exposure. A program reads a message, lets it sit as plain text in a staging buffer for a set time, then encrypts it with **AES-256**, stores only the ciphertext, and **wipes the plaintext**. Opening MARS's Data Segment before and after shows the readable message turn into zeros, with only the encrypted bytes left behind.

The project has two parts:

- **Encryption engine** (Person A, Kayden Java): a from-scratch AES-256 implementation in MIPS assembly.
- **Interface** (Person B, Johann Avenido): the program that reads the message, shows it in memory, waits, calls the engine, stores the ciphertext and wipes the plaintext.

**Status:** the Final Project I prototype is complete and tested. The full password vault from the specification (CTR mode for longer messages, master-password unlock, add/view/delete entries, auto-lock, memory-view mode) is planned and not yet built.

## Quick start

You need Java and `Mars4_5.jar` (the MARS MIPS simulator, from Missouri State University).

1. Start MARS: `java -jar Mars4_5.jar`
2. File, Open: choose **`build/demo_real.asm`** (the whole program joined into one file).
3. Settings: tick **Show Labels Window**. In the Data Segment, tick **ASCII**.
4. Click **Assemble** (wrench, F3), then **Run** (green arrow, F5).
5. Click in the Run I/O pane and type a message of up to 16 characters, then press Enter.
6. During the 20-second wait, click `input_buf` in the Labels window. The message is readable in memory.
7. After the program finishes, look at `input_buf` again (all zeros) and `cipher_buf` (the ciphertext).

Example run with the message `Hello CS240!`:

```
Plaintext now in input_buf:
48 65 6c 6c 6f 20 43 53 32 34 30 21 00 00 00 00
Waiting... take your 'before' screenshot now.
Encrypting and storing ciphertext in cipher_buf...
After wipe, input_buf (first 16 bytes):
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
cipher_buf (stored ciphertext):
6b b7 22 7c 15 2d 5b 54 f7 07 ae ee d3 4e a2 38
```

## How the demo works (the interface)

`src/main.asm` runs these steps in order:

| Step | What happens | Memory involved |
| --- | --- | --- |
| 1 | Read up to 16 characters from the console and zero-pad to a 16-byte block | `input_buf` |
| 2 | Print the block in hex. It is now readable in the Data Segment | `input_buf` |
| 3 | Wait 20 seconds (MARS sleep syscall) so the plaintext can be inspected and screenshotted | none |
| 4 | Copy the block to the working buffer, expand the hardcoded 32-byte key, encrypt the block | `state`, `round_keys`, `proto_key` |
| 5 | Copy only the ciphertext to its own buffer | `cipher_buf` |
| 6 | **Wipe** the plaintext buffer (64 bytes) and the working buffer (16 bytes) | `input_buf`, `state` |
| 7 | Print both buffers again: `input_buf` is zeros, `cipher_buf` holds ciphertext | |

The helper routines live in `src/util.asm`: `read_message`, `pad_block`, `copy_bytes`, `print_hex`, `wait_seconds` and `wipe`. All shared memory labels are defined once in `src/data.asm`, and the function signatures and register rules are in `CONTRACT.md`.

## How the encryption engine works

The engine is in `src/aes.asm` and provides two functions:

| Function | Inputs | Result |
| --- | --- | --- |
| `key_expansion` | `$a0` = 32-byte key, `$a1` = round-key buffer (240 bytes) | round keys filled |
| `aes_encrypt_block` | `$a0` = 16-byte block, `$a1` = round-key buffer | block encrypted in place |

**AES-256 in brief.** AES encrypts one 16-byte block at a time. The block is treated as a 4 x 4 grid of bytes (the state). A 32-byte key is stretched into 15 round keys of 16 bytes each. The block is then transformed over 14 rounds.

```
state = block XOR round_key[0]
for round 1 to 13:
    SubBytes      replace every byte using the S-box table (the non-linear step)
    ShiftRows     rotate row r of the grid left by r positions
    MixColumns    mix the 4 bytes of each column using arithmetic in GF(2^8)
    AddRoundKey   XOR the state with that round's key
final round (14): SubBytes, ShiftRows, AddRoundKey (no MixColumns)
```

**Implementation notes**

- **Key expansion** builds 60 four-byte words from the 8 words of the key. Every 8th word goes through a byte rotation, the S-box and a round constant (`rcon`). Word 4 of each group of 8 gets an extra S-box pass, which is specific to 256-bit keys.
- **MixColumns** needs multiplication by 2 and 3 in GF(2^8). `xtime` does the multiply-by-2 (shift left, then XOR with `0x1b` if the top bit was set), and the rest is built from XORs.
- **Tables.** `sbox` (256 bytes) and `rcon` (10 bytes) are stored in `src/data.asm`. They were generated from the mathematical definition (the inverse in GF(2^8) plus the AES affine transform) and cross-checked against an independent AES library, then confirmed by the official test vectors.
- **Layout.** The state and round keys are plain byte arrays, so only byte loads and stores are used and alignment does not matter.
- **Calling convention.** Standard MIPS: `$t` registers are scratch, and any function that uses `$s` registers saves and restores them. `aes_encrypt_block` keeps its two-argument signature by reading the round count (14, or 10 for the AES-128 test) from a variable set by `key_expansion`, so `key_expansion` must run first.
- Only the encrypt direction is implemented, which is all that counter mode (planned) needs.

## Repository layout

```
build.sh               joins the source files into one .asm for MARS
build/demo_real.asm    the finished demo, ready to open in MARS (generated by build.sh)
src/
  data.asm             shared memory labels, S-box, round constants
  main.asm             the demo program (Person B)
  util.asm             read, pad, copy, print, wait, wipe (Person B)
  aes.asm              AES-256 engine (Person A)
  stub/aes_stub.asm    placeholder used before the real engine was ready (not encryption)
tests/
  test_aes.asm         AES test suite (Person A)
  test_wipe.asm        wipe test (Person B)
tools/check_labels.py  checks the joined file for duplicate or missing labels
CONTRACT.md            function signatures and register rules both halves follow
STATUS.md              progress log
```

## Building and testing from source

MARS reads one file at a time, so `build.sh` joins the modules in a fixed order. It needs bash and Python 3.

```
bash build.sh demo-real     # build/demo_real.asm  : the demo with the real AES engine
bash build.sh demo-stub     # build/demo_stub.asm  : the demo with the placeholder (not encryption)
bash build.sh test_aes      # build/test_aes.asm   : AES tests
bash build.sh test_wipe     # build/test_wipe.asm  : wipe test
```

Open the generated file in MARS, then Assemble and Run. Or run it headless: `java -jar Mars4_5.jar nc build/test_aes.asm`. MARS prints harmless "out-of-range for a signed value" warnings for table bytes above 0x7f.

If you change any source file, rebuild `build/demo_real.asm` so it matches.

## Test results

**AES engine: 16 of 16 checks pass** (`bash build.sh test_aes`). Expected values for the first two come from FIPS-197; the rest were computed with an independent AES library.

| # | Type | Check |
| --- | --- | --- |
| 1 | edge | `xtime` on 0x00, 0x01, 0x57, 0xae, 0x80, 0xff |
| 2 | normal | AES-128, FIPS-197 C.1 |
| 3 | normal | AES-256, FIPS-197 C.3 |
| 4 | edge | AES-128, all-zero key and plaintext |
| 5 | edge | AES-256, all-zero key and plaintext |
| 6 | edge | AES-256, all-0xff key and plaintext |
| 7 | edge | AES-256, sequential key, all-zero plaintext |
| 8 | edge | AES-256, plaintext differing from C.3 by one bit |
| 9 | normal | AES-256, random key and plaintext #1 |
| 10 | normal | AES-256, random key and plaintext #2 |
| 11 | normal | AES-128, random key and plaintext |
| 12 | edge | AES-128 right after AES-256 in the same buffer (round count switches back) |
| 13 | normal | AES-256 last round key matches a reference key schedule |
| 14 | edge | same block encrypted twice gives the same ciphertext |
| 15 | edge | state and round keys at odd (unaligned) addresses |
| 16 | edge | `$s0-$s7` and `$sp` unchanged by both functions |

As a check that the tests can fail, changing one S-box byte or the `xtime` reduction constant made them report failures.

**Wipe:** `bash build.sh test_wipe` prints `PASS: wipe`. It fills a 64-byte buffer with `0xAA`, wipes the first 32 bytes, and confirms those bytes are zero and the other 32 are untouched.

**End to end:** the demo's ciphertext for `Hello CS240!` (`6b b7 22 7c 15 2d 5b 54 f7 07 ae ee d3 4e a2 38`) matches an independent AES-256 implementation using the same key.

## Limitations

- **Educational only.** It is not meant to protect real secrets.
- **Fixed key.** The prototype uses a hardcoded key (bytes `00` to `1f`, the same key as FIPS-197 C.3). The key and the expanded `round_keys` are not wiped.
- **One block, no mode.** Messages are limited to 16 characters and encrypted as a single block, so the same message always gives the same ciphertext. Counter mode with a fresh nonce is planned for longer messages.
- **Simulated protection.** Wiping is done in software. The plaintext is still readable during the wait by design, and MARS lets anyone inspect all memory.
- **No side-channel protection.** The S-box lookups depend on secret data, so timing attacks are not addressed.
- **Not yet built:** the password vault, master-password unlock, auto-lock timer and attacker-view mode from the specification.

## Team

| Member | Contribution |
| --- | --- |
| Person A: [add your name] | AES-256 engine (`src/aes.asm`), the S-box and round-constant tables, AES test suite |
| Person B: Johann Avenido | Demo program and interface (`src/main.asm`, `src/util.asm`, `src/data.asm` layout), wipe test, joining script and label checker |

## Sources and acknowledgements

- NIST, FIPS-197: Advanced Encryption Standard (algorithm and test vectors C.1 and C.3)
- MARS MIPS simulator 4.5, Missouri State University
- PyCryptodome, used only on a development machine to produce and cross-check expected ciphertexts and the S-box
- Both team members used Claude (Anthropic) as an AI assistant while writing and testing the code.
