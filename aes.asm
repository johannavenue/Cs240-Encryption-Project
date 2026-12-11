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
