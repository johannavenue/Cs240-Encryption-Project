# ============================================================
# data.asm  (SHARED: change only after both members agree)
# All .data labels used by both halves. See CONTRACT.md.
# ============================================================
        .eqv WAIT_SECONDS 20          # prototype wait before encrypt (seconds)

        .data
# --- AES tables: Person A fills these from FIPS-197 (never from memory) ---
sbox:        .space 256               # TODO(A): FIPS-197 Figure 7
rcon:        .space 10                # TODO(A): FIPS-197 Section 5.2 Rcon values

# --- AES working memory ---
master_key:  .space 32                # 32-byte AES-256 key
round_keys:  .space 240               # 15 round keys x 16 bytes
state:       .space 16                # working AES block

# --- Prototype memory (Final Project I) ---
input_buf:   .space 64                # plaintext staging buffer, wiped after use
cipher_buf:  .space 16                # stored ciphertext
# Hardcoded prototype key: bytes 00 01 02 ... 1f (same key as FIPS-197 C.3)
proto_key:   .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
             .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f

# --- Full vault (later milestones) ---
vault:       .space 512               # 8 entries x 64 bytes (label 16, user 16, pass 32)
key_check:   .space 16
             .align 2
entry_count: .word 0
locked:      .word 1
fail_count:  .word 0
last_active: .word 0
nonce_counter: .word 0
