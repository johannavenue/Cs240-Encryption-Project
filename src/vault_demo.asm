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
