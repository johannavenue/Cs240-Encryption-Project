# PROPOSED CONTRACT.md section: AES engine (Person A)

Status: proposal. Person B must agree before this goes into `CONTRACT.md`, and the decision is then logged in `STATUS.md`.

## Public functions

| Function | In | Out | Notes |
| --- | --- | --- | --- |
| `key_expansion` | `$a0` = 32-byte key addr, `$a1` = `round_keys` addr (240 bytes) | `round_keys` filled | AES-256. Clobbers `$t0-$t9`, `$a2`, `$a3`, `$v0`, `$v1`. Leaf, uses no `$s`. |
| `aes_encrypt_block` | `$a0` = 16-byte state addr, `$a1` = `round_keys` addr | state encrypted in place | Saves and restores every `$s` register it uses. Clobbers `$t`, `$a`, `$v` registers. |

Both match the draft signatures in the shared context (Section 10.2). Nothing changes for Person B.

## Extra function (only for the AES-128 checkpoint test)

| Function | In | Out |
| --- | --- | --- |
| `key_expansion_nk` | `$a0` = key addr, `$a1` = `round_keys` addr, `$a2` = Nk (4 or 8) | `round_keys` filled |

## Internal details (not part of the contract, listed so nobody reuses the names)

- Helper labels: `xtime`, `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key`, `key_expansion_nk`, `ke_*`, `mc_*`, `aeb_*`, `ark_loop`, `sb_loop`.
- `aes_rounds` (1 word, defined in `aes.asm`) holds the round count. `key_expansion` sets it to 14, and `aes_encrypt_block` reads it. This keeps `aes_encrypt_block` at two arguments.
- Callers must run `key_expansion` before `aes_encrypt_block`.

## Layout rules

- `state` and `round_keys` are plain byte arrays in FIPS-197 input order (byte `i` is row `i mod 4`, column `i div 4`).
- A 16-byte block is encrypted in place. A caller that needs the plaintext afterwards must copy it first.
- `round_keys` must be 240 bytes (15 x 16) for AES-256. Alignment does not matter, because only byte accesses are used.

## Labels AES needs from `data.asm`

| Label | Size | Contents |
| --- | --- | --- |
| `sbox` | 256 bytes | AES S-box |
| `rcon` | 10 bytes | Round constants |

The ready-made block is in `src/aes_tables.asm`. Either paste it into `src/data.asm` or have `build.sh` include it. Do not define `sbox` or `rcon` twice.

## Security note for the write-up

CTR mode (Person B) must never reuse a key and nonce pair. `aes_encrypt_block` has no side-channel protection (table lookups indexed by secret data), which is already listed as out of scope.
