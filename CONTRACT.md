# CONTRACT.md (DRAFT v0, proposed by Person B; Person A must agree before it is final)

Source of truth between the two halves. Change only with both members' agreement, and log it in STATUS.md.

## Conventions
- Args in $a0-$a3, result in $v0, $ra for return. $t0-$t9 are free to overwrite in any function.
- $s0-$s7 and $ra must be saved on the stack by any function that uses them.
- Functions below marked "leaf" call no other function.
- Labels are unique across the WHOLE built file (all modules become one file). Prefix local labels with the function name, e.g. `rm_loop`.
- Every module starts with `.text` or `.data`; only `main.asm` (and a test file) defines `main`.

## Prototype functions
| Function | Owner | Inputs | Output | Clobbers (besides $t) |
| --- | --- | --- | --- | --- |
| `read_message` | B | $a0 buffer, $a1 max chars | $v0 = length | $a1, $v0 |
| `pad_block` | B | $a0 buffer | first 16 bytes zero-padded | none |
| `copy_bytes` | B | $a0 src, $a1 dst, $a2 len | dst filled | none |
| `print_hex` | B | $a0 address, $a1 length | prints hex + newline | $a0, $v0 |
| `wait_seconds` | B | $a0 seconds | none | $a0, $v0 |
| `wipe` | B | $a0 address, $a1 length | bytes zeroed | none ($a0, $a1 preserved) |
| `key_expansion` | A | $a0 = 32-byte key, $a1 = round_keys | round_keys filled (240 bytes) | A to state |
| `aes_encrypt_block` | A | $a0 = 16-byte state, $a1 = round_keys | state encrypted in place | A to state |

A: please list in this table which registers your two functions clobber, and whether you need $s registers.

## .data labels (defined once, in src/data.asm)
`sbox` 256, `rcon` 10, `master_key` 32, `round_keys` 240, `state` 16, `input_buf` 64, `cipher_buf` 16, `proto_key` 32 (bytes 00..1f), `vault` 512, `key_check` 16, words: `entry_count`, `locked`, `fail_count`, `last_active`, `nonce_counter`.
`sbox` and `rcon` are reserved space only; Person A fills them from FIPS-197.

## Open questions for both
1. Does `aes_encrypt_block` assume `sbox`/`rcon` are already filled in data.asm? (B assumes yes.)
2. Is 20 s the prototype wait (`WAIT_SECONDS` in data.asm)? Rubric may say otherwise.
