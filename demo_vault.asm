# ---- src/data.asm ----
# ============================================================
# data.asm  (SHARED: change only after both members agree)
# All .data labels used by both halves. See CONTRACT.md.
# ============================================================
        .eqv WAIT_SECONDS 20          # prototype wait before encrypt (seconds)

        .data
# --- AES tables (Person A): generated from the GF(2^8) definition, checked against an independent AES implementation; re-check against FIPS-197 ---
sbox:
    .byte 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
    .byte 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
    .byte 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15
    .byte 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75
    .byte 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84
    .byte 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf
    .byte 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8
    .byte 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2
    .byte 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73
    .byte 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb
    .byte 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79
    .byte 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08
    .byte 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a
    .byte 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e
    .byte 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf
    .byte 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
rcon:
    .byte 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36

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

# ---- src/vault_demo.asm ----
# ============================================================
# vault_demo.asm  (Person B)  Final Project II demo: password vault
# Flow:  create master password -> store one secret encrypted ->
#        wipe password, key and plaintext -> unlock with password
#        (3 wrong tries lock the vault) -> show the secret again.
# Uses only Person A's key_expansion and aes_encrypt_block.
# Prototype simplifications (say so in the report):
#   * password -> key is "pad to 16 bytes, repeat twice", NOT a real KDF.
#   * one-block CTR: secret XOR AES(key, counter block). Counter 0 is
#     used for the password check, counter 1 for the secret.
# ============================================================
        .data
v_p_pw:    .asciiz "Create master password (max 16 chars): "
v_p_sec:   .asciiz "Enter a secret to store (max 16 chars): "
v_stored:  .asciiz "Stored. Vault now holds only ciphertext:\n"
v_wiped:   .asciiz "Password, key and plaintext wiped from memory.\n"
v_p_unl:   .asciiz "\nUNLOCK vault. Password: "
v_ok:      .asciiz "Password correct. Secret: "
v_bad:     .asciiz "Wrong password. Attempts left: "
v_locked:  .asciiz "Vault LOCKED after 3 wrong attempts.\n"
v_nl:      .asciiz "\n"
v_pw:      .space 64                  # password staging buffer, wiped after use

        .text
        .globl main
main:
        # ---- setup: master password ----
        li    $v0, 4
        la    $a0, v_p_pw
        syscall
        la    $a0, v_pw
        li    $a1, 16
        jal   read_message
        la    $a0, v_pw
        jal   pad_block
        la    $a0, v_pw
        jal   derive_key
        li    $a0, 0
        jal   make_ks                 # state = AES(key, counter 0)
        la    $a0, state
        la    $a1, key_check          # remember it so we can check later
        li    $a2, 16
        jal   copy_bytes

        # ---- store one secret, encrypted ----
        li    $v0, 4
        la    $a0, v_p_sec
        syscall
        la    $a0, input_buf
        li    $a1, 16
        jal   read_message
        la    $a0, input_buf
        jal   pad_block
        li    $a0, 1
        jal   make_ks                 # state = keystream for the secret
        la    $a0, input_buf
        la    $a1, state
        la    $a2, vault
        jal   xor16                   # vault = secret XOR keystream
        li    $v0, 4
        la    $a0, v_stored
        syscall
        la    $a0, vault
        li    $a1, 16
        jal   print_hex
        jal   wipe_all
        li    $v0, 4
        la    $a0, v_wiped
        syscall

        # ---- unlock attempts ----
unlock_loop:
        li    $v0, 4
        la    $a0, v_p_unl
        syscall
        la    $a0, v_pw
        li    $a1, 16
        jal   read_message
        la    $a0, v_pw
        jal   pad_block
        la    $a0, v_pw
        jal   derive_key
        li    $a0, 0
        jal   make_ks
        la    $a0, state              # does AES(key, 0) match key_check?
        la    $a1, key_check
        jal   same16                  # $v0 = 1 if equal
        bne   $v0, $zero, unlock_ok

        lw    $t0, fail_count         # wrong password
        addiu $t0, $t0, 1
        sw    $t0, fail_count
        jal   wipe_all
        li    $v0, 4
        la    $a0, v_bad
        syscall
        lw    $t0, fail_count
        li    $t1, 3
        subu  $a0, $t1, $t0
        addiu $a0, $a0, 48            # ASCII digit
        li    $v0, 11
        syscall
        li    $v0, 4
        la    $a0, v_nl
        syscall
        lw    $t0, fail_count
        slti  $t1, $t0, 3
        bne   $t1, $zero, unlock_loop
        li    $v0, 4
        la    $a0, v_locked
        syscall
        li    $v0, 10
        syscall

unlock_ok:
        li    $a0, 1
        jal   make_ks
        la    $a0, vault
        la    $a1, state
        la    $a2, input_buf
        jal   xor16                   # input_buf = secret again
        li    $v0, 4
        la    $a0, v_ok
        syscall
        li    $v0, 4
        la    $a0, input_buf
        syscall
        li    $v0, 4
        la    $a0, v_nl
        syscall
        jal   wipe_all
        li    $v0, 10
        syscall

# derive_key($a0 = 16-byte padded password): master_key = pw||pw, expand it.
derive_key:
        addiu $sp, $sp, -4
        sw    $ra, 0($sp)
        la    $a1, master_key
        li    $a2, 16
        jal   copy_bytes              # first half (a0 still = password)
        la    $a0, v_pw
        la    $a1, master_key
        addiu $a1, $a1, 16
        li    $a2, 16
        jal   copy_bytes              # second half
        la    $a0, master_key
        la    $a1, round_keys
        jal   key_expansion
        lw    $ra, 0($sp)
        addiu $sp, $sp, 4
        jr    $ra

# make_ks($a0 = counter 0..255): state = AES(key, 00..00 counter)
make_ks:
        addiu $sp, $sp, -8
        sw    $ra, 0($sp)
        sw    $s0, 4($sp)
        move  $s0, $a0
        la    $a0, state
        li    $a1, 16
        jal   wipe                    # zero the block
        la    $t0, state
        sb    $s0, 15($t0)            # counter in the last byte
        la    $a0, state
        la    $a1, round_keys
        jal   aes_encrypt_block
        lw    $s0, 4($sp)
        lw    $ra, 0($sp)
        addiu $sp, $sp, 8
        jr    $ra

# xor16($a0 = a, $a1 = b, $a2 = out): out[i] = a[i] XOR b[i], 16 bytes
xor16:
        li    $t0, 0
x16_loop:
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        addu  $t1, $a1, $t0
        lbu   $t3, 0($t1)
        xor   $t2, $t2, $t3
        addu  $t1, $a2, $t0
        sb    $t2, 0($t1)
        addiu $t0, $t0, 1
        slti  $t4, $t0, 16
        bne   $t4, $zero, x16_loop
        jr    $ra

# same16($a0 = a, $a1 = b) -> $v0 = 1 if all 16 bytes equal, else 0
same16:
        li    $t0, 0
s16_loop:
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        addu  $t1, $a1, $t0
        lbu   $t3, 0($t1)
        bne   $t2, $t3, s16_diff
        addiu $t0, $t0, 1
        slti  $t4, $t0, 16
        bne   $t4, $zero, s16_loop
        li    $v0, 1
        jr    $ra
s16_diff:
        li    $v0, 0
        jr    $ra

# wipe_all: zero every readable copy (password, secret, key, schedule, block)
wipe_all:
        addiu $sp, $sp, -4
        sw    $ra, 0($sp)
        la    $a0, v_pw
        li    $a1, 64
        jal   wipe
        la    $a0, input_buf
        li    $a1, 64
        jal   wipe
        la    $a0, state
        li    $a1, 16
        jal   wipe
        la    $a0, master_key
        li    $a1, 32
        jal   wipe
        la    $a0, round_keys
        li    $a1, 240
        jal   wipe
        lw    $ra, 0($sp)
        addiu $sp, $sp, 4
        jr    $ra

# ---- src/util.asm ----
# ============================================================
# util.asm  (Person B)
# Leaf functions: none of them calls another function, so none
# needs to save $ra. All use only $t registers unless noted.
# ============================================================
        .text

# read_message($a0 = buffer, $a1 = max chars) -> $v0 = length read
# Reads a line with syscall 8, removes the trailing newline.
# Clobbers: $a1, $v0, $t0-$t3. Buffer must hold max chars + 2 bytes.
read_message:
        move  $t0, $a0                # t0 = buffer start
        addiu $a1, $a1, 1             # syscall 8 stores at most (n-1) chars
        li    $v0, 8
        syscall
        li    $v0, 0                  # v0 = length counter
rm_loop:
        addu  $t1, $t0, $v0
        lbu   $t2, 0($t1)
        beq   $t2, $zero, rm_done     # reached terminating null
        li    $t3, 10
        beq   $t2, $t3, rm_strip      # reached newline
        addiu $v0, $v0, 1
        j     rm_loop
rm_strip:
        sb    $zero, 0($t1)           # replace newline with null
rm_done:
        jr    $ra

# pad_block($a0 = buffer) -> first 16 bytes zero-padded after the text
# Clobbers: $t0-$t3.
pad_block:
        li    $t0, 0                  # t0 = index
        li    $t3, 16
pb_find:
        beq   $t0, $t3, pb_done       # 16 chars, nothing to pad
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        beq   $t2, $zero, pb_fill     # found end of text
        addiu $t0, $t0, 1
        j     pb_find
pb_fill:
        beq   $t0, $t3, pb_done
        addu  $t1, $a0, $t0
        sb    $zero, 0($t1)
        addiu $t0, $t0, 1
        j     pb_fill
pb_done:
        jr    $ra

# copy_bytes($a0 = source, $a1 = destination, $a2 = length)
# Clobbers: $t0-$t3.
copy_bytes:
        li    $t0, 0
cb_loop:
        beq   $t0, $a2, cb_done
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        addu  $t3, $a1, $t0
        sb    $t2, 0($t3)
        addiu $t0, $t0, 1
        j     cb_loop
cb_done:
        jr    $ra

# print_hex($a0 = address, $a1 = length)
# Prints each byte as two hex digits separated by spaces, then a newline.
# Clobbers: $a0, $v0, $t0-$t6.
print_hex:
        move  $t0, $a0                # t0 = address (a0 is needed by syscall)
        move  $t1, $a1                # t1 = length
        li    $t2, 0                  # t2 = index
ph_loop:
        beq   $t2, $t1, ph_end
        addu  $t3, $t0, $t2
        lbu   $t4, 0($t3)
        srl   $t5, $t4, 4             # high nibble
        slti  $t6, $t5, 10
        bne   $t6, $zero, ph_hi_digit
        addiu $a0, $t5, 87            # 'a' - 10
        j     ph_hi_print
ph_hi_digit:
        addiu $a0, $t5, 48            # '0'
ph_hi_print:
        li    $v0, 11
        syscall
        andi  $t5, $t4, 0x0F          # low nibble
        slti  $t6, $t5, 10
        bne   $t6, $zero, ph_lo_digit
        addiu $a0, $t5, 87
        j     ph_lo_print
ph_lo_digit:
        addiu $a0, $t5, 48
ph_lo_print:
        li    $v0, 11
        syscall
        li    $a0, 32                 # space
        li    $v0, 11
        syscall
        addiu $t2, $t2, 1
        j     ph_loop
ph_end:
        li    $a0, 10                 # newline
        li    $v0, 11
        syscall
        jr    $ra

# wait_seconds($a0 = seconds)   (syscall 32 takes milliseconds)
# Clobbers: $a0, $v0, $t0.
wait_seconds:
        li    $t0, 1000
        mul   $a0, $a0, $t0
        li    $v0, 32
        syscall
        jr    $ra

# wipe($a0 = address, $a1 = length) -> bytes set to zero
# Preserves $a0, $a1. Clobbers: $t0, $t1.
wipe:
        move  $t0, $a0
        addu  $t1, $a0, $a1           # t1 = end address
wipe_loop:
        beq   $t0, $t1, wipe_done
        sb    $zero, 0($t0)
        addiu $t0, $t0, 1
        j     wipe_loop
wipe_done:
        jr    $ra

# ---- src/aes.asm ----
# =====================================================================
# src/aes.asm  --  AES engine (Person A)
#
# Public functions (see CONTRACT):
#   key_expansion($a0 = 32-byte key addr, $a1 = round_keys addr)   AES-256
#   aes_encrypt_block($a0 = 16-byte state addr, $a1 = round_keys)  in place
#
# Extra public function (used by the AES-128 checkpoint test):
#   key_expansion_nk($a0 = key addr, $a1 = round_keys addr, $a2 = Nk)
#       Nk = 4 -> AES-128 (10 rounds), Nk = 8 -> AES-256 (14 rounds)
#
# Internal helpers: sub_bytes, shift_rows, mix_columns, add_round_key, xtime
#
# Needs these labels from data.asm: sbox (256 bytes), rcon (10 bytes).
# Layout: state and round keys are byte arrays in FIPS-197 input order,
#         so state byte i is row (i mod 4), column (i div 4).
#         round_keys = 4*(Nr+1) words stored as consecutive bytes.
#
# Calling convention: $t registers are free to overwrite, $s registers
# are saved/restored by any function that uses them. $a registers may
# be clobbered by callees.
# =====================================================================

.data
aes_rounds: .word 14            # Nr, set by key_expansion / key_expansion_nk

.text

# ---------------------------------------------------------------------
# xtime: multiply a byte by 2 in GF(2^8), reducing by x^8+x^4+x^3+x+1
# in : $a0 = byte (0..255)
# out: $v0 = byte * 2 (0..255)
# uses: $t0
# ---------------------------------------------------------------------
xtime:
    sll  $v0, $a0, 1
    andi $t0, $a0, 0x80          # was the top bit set?
    beq  $t0, $zero, xtime_done
    xori $v0, $v0, 0x1b          # reduce by the AES polynomial
xtime_done:
    andi $v0, $v0, 0xff          # drop bit 8
    jr   $ra

# ---------------------------------------------------------------------
# add_round_key: state[i] ^= roundkey[i] for i = 0..15
# in : $a0 = state addr, $a1 = round key addr (16 bytes)
# out: state updated in place
# uses: $t0-$t5
# ---------------------------------------------------------------------
add_round_key:
    li   $t0, 0
ark_loop:
    addu $t1, $a0, $t0
    addu $t2, $a1, $t0
    lbu  $t3, 0($t1)
    lbu  $t4, 0($t2)
    xor  $t3, $t3, $t4
    sb   $t3, 0($t1)
    addiu $t0, $t0, 1
    slti $t5, $t0, 16
    bne  $t5, $zero, ark_loop
    jr   $ra

# ---------------------------------------------------------------------
# sub_bytes: state[i] = sbox[state[i]]
# in : $a0 = state addr
# out: state updated in place
# uses: $t0-$t5
# ---------------------------------------------------------------------
sub_bytes:
    la   $t5, sbox
    li   $t0, 0
sb_loop:
    addu $t1, $a0, $t0
    lbu  $t2, 0($t1)
    addu $t3, $t5, $t2
    lbu  $t4, 0($t3)
    sb   $t4, 0($t1)
    addiu $t0, $t0, 1
    slti $t3, $t0, 16
    bne  $t3, $zero, sb_loop
    jr   $ra

# ---------------------------------------------------------------------
# shift_rows: row r is rotated left by r positions.
# Row r lives at byte offsets r, 4+r, 8+r, 12+r.
# in : $a0 = state addr
# out: state updated in place
# uses: $t0-$t3
# ---------------------------------------------------------------------
shift_rows:
    # row 1: rotate left by 1
    lbu  $t0, 1($a0)
    lbu  $t1, 5($a0)
    lbu  $t2, 9($a0)
    lbu  $t3, 13($a0)
    sb   $t1, 1($a0)
    sb   $t2, 5($a0)
    sb   $t3, 9($a0)
    sb   $t0, 13($a0)
    # row 2: rotate left by 2 (two swaps)
    lbu  $t0, 2($a0)
    lbu  $t1, 6($a0)
    lbu  $t2, 10($a0)
    lbu  $t3, 14($a0)
    sb   $t2, 2($a0)
    sb   $t3, 6($a0)
    sb   $t0, 10($a0)
    sb   $t1, 14($a0)
    # row 3: rotate left by 3 (= right by 1)
    lbu  $t0, 3($a0)
    lbu  $t1, 7($a0)
    lbu  $t2, 11($a0)
    lbu  $t3, 15($a0)
    sb   $t3, 3($a0)
    sb   $t0, 7($a0)
    sb   $t1, 11($a0)
    sb   $t2, 15($a0)
    jr   $ra

# ---------------------------------------------------------------------
# mix_columns: each column (a0,a1,a2,a3) becomes
#   b0 = a0 ^ t ^ xtime(a0^a1)     where t = a0^a1^a2^a3
#   b1 = a1 ^ t ^ xtime(a1^a2)
#   b2 = a2 ^ t ^ xtime(a2^a3)
#   b3 = a3 ^ t ^ xtime(a3^a0)
# (same result as the matrix with 2,3,1,1 but needs only xtime)
# in : $a0 = state addr
# out: state updated in place
# uses: $s0-$s6 (saved), $t1, $a0, $v0 (via xtime)
# ---------------------------------------------------------------------
mix_columns:
    addiu $sp, $sp, -32
    sw   $ra, 28($sp)
    sw   $s0, 24($sp)
    sw   $s1, 20($sp)
    sw   $s2, 16($sp)
    sw   $s3, 12($sp)
    sw   $s4, 8($sp)
    sw   $s5, 4($sp)
    sw   $s6, 0($sp)
    move $s0, $a0                # column pointer
    addiu $s6, $a0, 16           # end of state
mc_loop:
    lbu  $s1, 0($s0)             # a0
    lbu  $s2, 1($s0)             # a1
    lbu  $s3, 2($s0)             # a2
    lbu  $s4, 3($s0)             # a3
    xor  $s5, $s1, $s2
    xor  $s5, $s5, $s3
    xor  $s5, $s5, $s4           # s5 = t
    # b0
    xor  $a0, $s1, $s2
    jal  xtime
    xor  $t1, $s1, $s5
    xor  $t1, $t1, $v0
    sb   $t1, 0($s0)
    # b1
    xor  $a0, $s2, $s3
    jal  xtime
    xor  $t1, $s2, $s5
    xor  $t1, $t1, $v0
    sb   $t1, 1($s0)
    # b2
    xor  $a0, $s3, $s4
    jal  xtime
    xor  $t1, $s3, $s5
    xor  $t1, $t1, $v0
    sb   $t1, 2($s0)
    # b3
    xor  $a0, $s4, $s1
    jal  xtime
    xor  $t1, $s4, $s5
    xor  $t1, $t1, $v0
    sb   $t1, 3($s0)
    addiu $s0, $s0, 4
    bne  $s0, $s6, mc_loop
    lw   $s6, 0($sp)
    lw   $s5, 4($sp)
    lw   $s4, 8($sp)
    lw   $s3, 12($sp)
    lw   $s2, 16($sp)
    lw   $s1, 20($sp)
    lw   $s0, 24($sp)
    lw   $ra, 28($sp)
    addiu $sp, $sp, 32
    jr   $ra

# ---------------------------------------------------------------------
# aes_encrypt_block: encrypt one 16-byte block in place.
# Uses the round count stored by the most recent key expansion
# (14 after key_expansion, 10 after key_expansion_nk with Nk = 4).
# in : $a0 = state addr (16 bytes), $a1 = round_keys addr
# out: state holds the ciphertext
# uses: $s0-$s3 (saved), plus whatever the helpers use
# ---------------------------------------------------------------------
aes_encrypt_block:
    addiu $sp, $sp, -24
    sw   $ra, 20($sp)
    sw   $s0, 16($sp)
    sw   $s1, 12($sp)
    sw   $s2, 8($sp)
    sw   $s3, 4($sp)
    move $s0, $a0                # state
    move $s1, $a1                # round keys
    lw   $s3, aes_rounds         # Nr
    # round 0: add_round_key
    move $a0, $s0
    move $a1, $s1
    jal  add_round_key
    li   $s2, 1                  # round counter
aeb_round:
    beq  $s2, $s3, aeb_final
    move $a0, $s0
    jal  sub_bytes
    move $a0, $s0
    jal  shift_rows
    move $a0, $s0
    jal  mix_columns
    sll  $t0, $s2, 4             # round * 16
    addu $a1, $s1, $t0
    move $a0, $s0
    jal  add_round_key
    addiu $s2, $s2, 1
    j    aeb_round
aeb_final:                       # last round has no mix_columns
    move $a0, $s0
    jal  sub_bytes
    move $a0, $s0
    jal  shift_rows
    sll  $t0, $s3, 4             # Nr * 16
    addu $a1, $s1, $t0
    move $a0, $s0
    jal  add_round_key
    lw   $s3, 4($sp)
    lw   $s2, 8($sp)
    lw   $s1, 12($sp)
    lw   $s0, 16($sp)
    lw   $ra, 20($sp)
    addiu $sp, $sp, 24
    jr   $ra

# ---------------------------------------------------------------------
# key_expansion: AES-256 key schedule (the signature in the contract)
# in : $a0 = 32-byte key addr, $a1 = round_keys addr (240 bytes)
# out: round_keys filled, aes_rounds = 14
# ---------------------------------------------------------------------
key_expansion:
    li   $a2, 8
    j    key_expansion_nk        # tail call, returns to our caller

# ---------------------------------------------------------------------
# key_expansion_nk: general key schedule
# in : $a0 = key addr (4*Nk bytes), $a1 = round_keys addr,
#      $a2 = Nk (4 or 8)
# out: round_keys filled with 4*(Nr+1) words, aes_rounds = Nk + 6
# uses: $t0-$t9, $a3, $v0, $v1 (leaf function, nothing saved)
#
# Algorithm (FIPS-197 Sec. 5.2), w[i] = 4 bytes at round_keys + 4*i:
#   i < Nk           : w[i] = key word i
#   i mod Nk == 0    : w[i] = w[i-Nk] ^ SubWord(RotWord(w[i-1])) ^ Rcon[i/Nk]
#   Nk > 6, i mod Nk == 4 : w[i] = w[i-Nk] ^ SubWord(w[i-1])
#   otherwise        : w[i] = w[i-Nk] ^ w[i-1]
# ---------------------------------------------------------------------
key_expansion_nk:
    addiu $t0, $a2, 6            # Nr = Nk + 6
    sw   $t0, aes_rounds
    sll  $t1, $a2, 2             # key length in bytes
    li   $t2, 0
ke_copy:                         # round_keys[0 .. 4*Nk) = key
    addu $t3, $a0, $t2
    lbu  $t4, 0($t3)
    addu $t3, $a1, $t2
    sb   $t4, 0($t3)
    addiu $t2, $t2, 1
    bne  $t2, $t1, ke_copy
    addiu $t9, $t0, 1
    sll  $t9, $t9, 2             # total words = 4*(Nr+1)
    la   $t7, sbox
    move $t8, $a2                # i = Nk
ke_loop:
    beq  $t8, $t9, ke_done
    sll  $t4, $t8, 2
    addu $t4, $t4, $a1           # t4 = &w[i]
    lbu  $t0, -4($t4)            # temp = w[i-1] as bytes t0..t3
    lbu  $t1, -3($t4)
    lbu  $t2, -2($t4)
    lbu  $t3, -1($t4)
    div  $t8, $a2
    mfhi $t5                     # i mod Nk
    mflo $t6                     # i div Nk
    bne  $t5, $zero, ke_not_first
    # RotWord then SubWord: (t0,t1,t2,t3) -> sbox(t1,t2,t3,t0)
    addu $a3, $t7, $t1
    lbu  $v0, 0($a3)
    addu $a3, $t7, $t2
    lbu  $v1, 0($a3)
    addu $a3, $t7, $t3
    lbu  $t2, 0($a3)
    addu $a3, $t7, $t0
    lbu  $t3, 0($a3)
    la   $a3, rcon
    addiu $t6, $t6, -1           # rcon index = i/Nk - 1
    addu $a3, $a3, $t6
    lbu  $t6, 0($a3)
    xor  $t0, $v0, $t6           # first byte also gets Rcon
    move $t1, $v1
    j    ke_xor
ke_not_first:
    slti $a3, $a2, 7
    bne  $a3, $zero, ke_xor      # Nk < 7 (AES-128): no extra SubWord
    li   $a3, 4
    bne  $t5, $a3, ke_xor        # only when i mod Nk == 4
    addu $a3, $t7, $t0           # SubWord only
    lbu  $t0, 0($a3)
    addu $a3, $t7, $t1
    lbu  $t1, 0($a3)
    addu $a3, $t7, $t2
    lbu  $t2, 0($a3)
    addu $a3, $t7, $t3
    lbu  $t3, 0($a3)
ke_xor:                          # w[i] = w[i-Nk] ^ temp
    sll  $a3, $a2, 2
    subu $a3, $t4, $a3           # a3 = &w[i-Nk]
    lbu  $v0, 0($a3)
    xor  $t0, $t0, $v0
    sb   $t0, 0($t4)
    lbu  $v0, 1($a3)
    xor  $t1, $t1, $v0
    sb   $t1, 1($t4)
    lbu  $v0, 2($a3)
    xor  $t2, $t2, $v0
    sb   $t2, 2($t4)
    lbu  $v0, 3($a3)
    xor  $t3, $t3, $v0
    sb   $t3, 3($t4)
    addiu $t8, $t8, 1
    j    ke_loop
ke_done:
    jr   $ra

