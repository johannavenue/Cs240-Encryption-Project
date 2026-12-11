# =====================================================================
# tests/test_aes.asm  --  AES tests (Person A)
#
# 16 checks, each reported as PASS/FAIL ([normal] = typical input,
# [edge] = boundary or unusual input):
#   1.      xtime on edge values (0x00, 0x01, 0x80, 0xff, FIPS examples)
#   2-12.   11 known-answer encryptions (AES-128 and AES-256), table driven.
#           FIPS-197 C.1 and C.3 are the official vectors; the others were
#           computed with an independent AES library (see README).
#   13.     last AES-256 round key matches a reference key schedule
#   14.     encrypting the same block twice gives the same ciphertext
#   15.     state and round keys at unaligned (odd) addresses
#   16.     $s registers and $sp preserved by key_expansion + aes_encrypt_block
#
# Assemble together with src/aes.asm and src/aes_tables.asm
# (build_test_aes.sh does the joining). Labels here start with t_.
# Records in t_kats run in order and share one round_keys buffer, so
# consecutive AES-128 / AES-256 cases also test re-keying.
# =====================================================================

.data
# ---- known-answer vectors (ciphertexts computed by an independent AES library) ----
t_k_c1: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
t_p_c1: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
t_e_c1: .byte 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
t_n_c1: .asciiz "[normal] AES-128 FIPS-197 C.1"
t_k_c3: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
t_p_c3: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
t_e_c3: .byte 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
t_n_c3: .asciiz "[normal] AES-256 FIPS-197 C.3"
t_k_z128: .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
t_p_z128: .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
t_e_z128: .byte 0x66,0xe9,0x4b,0xd4,0xef,0x8a,0x2c,0x3b,0x88,0x4c,0xfa,0x59,0xca,0x34,0x2b,0x2e
t_n_z128: .asciiz "[edge] AES-128 all-zero key, all-zero plaintext"
t_k_z256: .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
t_p_z256: .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
t_e_z256: .byte 0xdc,0x95,0xc0,0x78,0xa2,0x40,0x89,0x89,0xad,0x48,0xa2,0x14,0x92,0x84,0x20,0x87
t_n_z256: .asciiz "[edge] AES-256 all-zero key, all-zero plaintext"
t_k_f256: .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
t_p_f256: .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
t_e_f256: .byte 0xd5,0xf9,0x3d,0x6d,0x33,0x11,0xcb,0x30,0x9f,0x23,0x62,0x1b,0x02,0xfb,0xd5,0xe2
t_n_f256: .asciiz "[edge] AES-256 all-0xff key, all-0xff plaintext"
t_k_zp: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
t_p_zp: .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
t_e_zp: .byte 0xf2,0x90,0x00,0xb6,0x2a,0x49,0x9f,0xd0,0xa9,0xf3,0x9a,0x6a,0xdd,0x2e,0x77,0x80
t_n_zp: .asciiz "[edge] AES-256 sequential key, all-zero plaintext"
t_k_bit: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
t_p_bit: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xfe
t_e_bit: .byte 0xf0,0x62,0xd2,0x91,0x46,0x4c,0xd0,0x99,0xcc,0xd3,0xc9,0xd2,0x92,0xe2,0x3f,0x9a
t_n_bit: .asciiz "[edge] AES-256 plaintext differs from C.3 by one bit"
t_k_r1: .byte 0xf4,0x64,0x2c,0xeb,0x7f,0xe8,0x88,0x76,0x06,0x83,0x11,0xd7,0x76,0xeb,0xfb,0xf7,0xae,0x0c,0xaf,0x82,0x9e,0x53,0x7f,0x19,0xa8,0x70,0xe0,0x26,0x3a,0x98,0x34,0xd9
t_p_r1: .byte 0xaa,0x15,0x39,0x3b,0xee,0x17,0xa1,0x02,0x39,0xfe,0x38,0x7c,0x79,0x86,0x98,0x33
t_e_r1: .byte 0x4a,0xf4,0x19,0xf3,0xdb,0x8e,0xed,0x8d,0x97,0xa6,0x9b,0x8c,0x01,0x9b,0x0b,0x75
t_n_r1: .asciiz "[normal] AES-256 random key and plaintext #1"
t_k_r2: .byte 0x81,0xf5,0x24,0x20,0x8d,0xb5,0xc2,0x03,0x13,0x7a,0xad,0xf4,0x68,0xd5,0xfd,0xa4,0xe1,0x35,0xe6,0x65,0x50,0x29,0x65,0x89,0xff,0x36,0x0a,0xf2,0x5b,0xc9,0x8a,0xfd
t_p_r2: .byte 0x8b,0x97,0xb3,0x3c,0x39,0x0b,0x8e,0x82,0x9a,0x5d,0x36,0xeb,0xf1,0x89,0x41,0x60
t_e_r2: .byte 0x46,0xf1,0xa4,0x57,0x72,0x86,0x7c,0x34,0x20,0x69,0xa6,0x41,0x18,0xf0,0xf0,0x43
t_n_r2: .asciiz "[normal] AES-256 random key and plaintext #2"
t_k_r3: .byte 0x50,0x66,0x35,0x2d,0xb7,0x28,0x6b,0x9f,0xeb,0x0b,0x5a,0xf0,0x34,0x9e,0x6e,0x61
t_p_r3: .byte 0xaa,0xaa,0xb2,0x84,0x3b,0xe5,0x34,0x85,0x16,0xf2,0x60,0xee,0x79,0x8f,0x37,0xf0
t_e_r3: .byte 0xe9,0x89,0xa2,0x7a,0x8b,0x0d,0x75,0x1c,0xc8,0x74,0x4a,0x4f,0x1e,0xa0,0x94,0xf3
t_n_r3: .asciiz "[normal] AES-128 random key and plaintext"
t_k_c1b: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
t_p_c1b: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
t_e_c1b: .byte 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
t_n_c1b: .asciiz "[edge] AES-128 re-key right after AES-256 (round count switches back)"
# ---- record table: name, key, Nk, plaintext, expected (5 words each) ----
.align 2
t_kats:
    .word t_n_c1, t_k_c1, 4, t_p_c1, t_e_c1
    .word t_n_c3, t_k_c3, 8, t_p_c3, t_e_c3
    .word t_n_z128, t_k_z128, 4, t_p_z128, t_e_z128
    .word t_n_z256, t_k_z256, 8, t_p_z256, t_e_z256
    .word t_n_f256, t_k_f256, 8, t_p_f256, t_e_f256
    .word t_n_zp, t_k_zp, 8, t_p_zp, t_e_zp
    .word t_n_bit, t_k_bit, 8, t_p_bit, t_e_bit
    .word t_n_r1, t_k_r1, 8, t_p_r1, t_e_r1
    .word t_n_r2, t_k_r2, 8, t_p_r2, t_e_r2
    .word t_n_r3, t_k_r3, 4, t_p_r3, t_e_r3
    .word t_n_c1b, t_k_c1b, 4, t_p_c1b, t_e_c1b
t_kats_end:
t_xt_pairs: .byte 0x00,0x00,0x01,0x02,0x57,0xae,0xae,0x47,0x80,0x1b,0xff,0xe5
t_xt_count: .word 6
t_lastrk: .byte 0x24,0xfc,0x79,0xcc,0xbf,0x09,0x79,0xe9,0x37,0x1a,0xc2,0x3c,0x6d,0x68,0xde,0x36
.align 2
t_rk:     .space 240
t_state:  .space 16
t_out1:   .space 16
t_ub1:    .space 20              # unaligned state lives at t_ub1 + 1
.align 2
t_ub2:    .space 244             # unaligned round keys live at t_ub2 + 1
.align 2
t_fails:  .word 0
t_total:  .word 0
t_saved_sp: .word 0
t_cur_exp: .word 0
t_hexbuf: .asciiz "00"
t_hexchars: .ascii "0123456789abcdef"

t_banner: .asciiz "=== AES tests (Person A) ===\n"
t_n_xt:   .asciiz "[edge] xtime on 0x00, 0x01, 0x57, 0xae, 0x80, 0xff"
t_n_lrk:  .asciiz "[normal] AES-256 last round key matches reference key schedule"
t_n_det:  .asciiz "[edge] same block encrypted twice gives same ciphertext"
t_n_ual:  .asciiz "[edge] state and round keys at unaligned (odd) addresses"
t_n_reg:  .asciiz "[edge] s-registers and sp preserved"
t_got:    .asciiz "  got:      "
t_want:   .asciiz "  expected: "
t_pass:   .asciiz ": PASS\n"
t_fail:   .asciiz ": FAIL\n"
t_nl:     .asciiz "\n"
t_sum1:   .asciiz "Passed "
t_sum2:   .asciiz " of "
t_sum3:   .asciiz " tests\n"
t_all_ok: .asciiz "ALL TESTS PASSED\n"
t_some_bad: .asciiz "SOME TESTS FAILED\n"

.text
main:
    la   $a0, t_banner
    li   $v0, 4
    syscall

    # ---------------- xtime edge values ----------------
    li   $t9, 1
    la   $s0, t_xt_pairs
    lw   $s1, t_xt_count
xt_loop:
    beq  $s1, $zero, xt_done
    lbu  $a0, 0($s0)
    jal  xtime
    lbu  $t0, 1($s0)
    beq  $v0, $t0, xt_ok
    li   $t9, 0
xt_ok:
    addiu $s0, $s0, 2
    addiu $s1, $s1, -1
    j    xt_loop
xt_done:
    la   $a0, t_n_xt
    move $a1, $t9
    jal  t_report

    # ---------------- known-answer table ----------------
    la   $s0, t_kats
    la   $s1, t_kats_end
kat_loop:
    beq  $s0, $s1, kat_done
    move $a0, $s0
    jal  t_run_kat
    addiu $s0, $s0, 20
    j    kat_loop
kat_done:

    # ---------------- last round key (AES-256, key 00..1f) ----------------
    la   $a0, t_k_c3
    la   $a1, t_rk
    jal  key_expansion
    la   $a0, t_n_lrk
    la   $a1, t_rk
    addiu $a1, $a1, 224
    la   $a2, t_lastrk
    jal  t_check_block

    # ---------------- determinism ----------------
    la   $a0, t_p_c3
    la   $a1, t_state
    jal  t_copy16
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    la   $a0, t_state
    la   $a1, t_out1
    jal  t_copy16
    la   $a0, t_p_c3
    la   $a1, t_state
    jal  t_copy16
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    la   $a0, t_n_det
    la   $a1, t_state
    la   $a2, t_out1
    jal  t_check_block

    # ---------------- unaligned addresses ----------------
    la   $a0, t_k_c3
    la   $a1, t_ub2
    addiu $a1, $a1, 1            # round keys at an odd address
    jal  key_expansion
    la   $a0, t_p_c3
    la   $a1, t_ub1
    addiu $a1, $a1, 1            # state at an odd address
    jal  t_copy16
    la   $a0, t_ub1
    addiu $a0, $a0, 1
    la   $a1, t_ub2
    addiu $a1, $a1, 1
    jal  aes_encrypt_block
    la   $a0, t_n_ual
    la   $a1, t_ub1
    addiu $a1, $a1, 1
    la   $a2, t_e_c3
    jal  t_check_block

    # ---------------- register preservation ----------------
    la   $a0, t_p_c3
    la   $a1, t_state
    jal  t_copy16
    li   $s0, 0xA5A50001
    li   $s1, 0xA5A50002
    li   $s2, 0xA5A50003
    li   $s3, 0xA5A50004
    li   $s4, 0xA5A50005
    li   $s5, 0xA5A50006
    li   $s6, 0xA5A50007
    li   $s7, 0xA5A50008
    sw   $sp, t_saved_sp
    la   $a0, t_k_c3
    la   $a1, t_rk
    jal  key_expansion
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    li   $t9, 1
    li   $t0, 0xA5A50001
    bne  $s0, $t0, reg_bad
    li   $t0, 0xA5A50002
    bne  $s1, $t0, reg_bad
    li   $t0, 0xA5A50003
    bne  $s2, $t0, reg_bad
    li   $t0, 0xA5A50004
    bne  $s3, $t0, reg_bad
    li   $t0, 0xA5A50005
    bne  $s4, $t0, reg_bad
    li   $t0, 0xA5A50006
    bne  $s5, $t0, reg_bad
    li   $t0, 0xA5A50007
    bne  $s6, $t0, reg_bad
    li   $t0, 0xA5A50008
    bne  $s7, $t0, reg_bad
    lw   $t0, t_saved_sp
    bne  $sp, $t0, reg_bad
    j    reg_done
reg_bad:
    li   $t9, 0
reg_done:
    la   $a0, t_n_reg
    move $a1, $t9
    jal  t_report

    # ---------------- Summary ----------------
    la   $a0, t_sum1
    li   $v0, 4
    syscall
    lw   $t0, t_total
    lw   $t1, t_fails
    subu $a0, $t0, $t1
    li   $v0, 1
    syscall
    la   $a0, t_sum2
    li   $v0, 4
    syscall
    lw   $a0, t_total
    li   $v0, 1
    syscall
    la   $a0, t_sum3
    li   $v0, 4
    syscall
    lw   $t0, t_fails
    bne  $t0, $zero, summary_bad
    la   $a0, t_all_ok
    j    summary_print
summary_bad:
    la   $a0, t_some_bad
summary_print:
    li   $v0, 4
    syscall
    li   $v0, 10
    syscall

# ---------------------------------------------------------------------
# t_run_kat: run one known-answer record
# in: $a0 = record address (name, key, Nk, plaintext, expected)
# ---------------------------------------------------------------------
t_run_kat:
    addiu $sp, $sp, -20
    sw   $ra, 16($sp)
    sw   $s0, 12($sp)
    sw   $s1, 8($sp)
    sw   $s2, 4($sp)
    sw   $s3, 0($sp)
    move $t9, $a0
    lw   $s0, 0($t9)             # name
    lw   $s1, 4($t9)             # key
    lw   $s2, 8($t9)             # Nk
    lw   $s3, 12($t9)            # plaintext
    lw   $t8, 16($t9)            # expected
    sw   $t8, t_cur_exp
    move $a0, $s1
    la   $a1, t_rk
    li   $t0, 8
    bne  $s2, $t0, kat_nk        # AES-256 goes through the contract function
    jal  key_expansion
    j    kat_expanded
kat_nk:
    move $a2, $s2
    jal  key_expansion_nk
kat_expanded:
    move $a0, $s3
    la   $a1, t_state
    jal  t_copy16
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    move $a0, $s0
    la   $a1, t_state
    lw   $a2, t_cur_exp
    jal  t_check_block
    lw   $s3, 0($sp)
    lw   $s2, 4($sp)
    lw   $s1, 8($sp)
    lw   $s0, 12($sp)
    lw   $ra, 16($sp)
    addiu $sp, $sp, 20
    jr   $ra

# ---------------------------------------------------------------------
# t_report: print "<name>: PASS/FAIL", count total and failures
# in: $a0 = name string, $a1 = 1 if passed else 0
# ---------------------------------------------------------------------
t_report:
    move $t0, $a1
    lw   $t1, t_total
    addiu $t1, $t1, 1
    sw   $t1, t_total
    li   $v0, 4
    syscall                      # prints the name already in $a0
    bne  $t0, $zero, t_report_ok
    la   $a0, t_fail
    li   $v0, 4
    syscall
    lw   $t1, t_fails
    addiu $t1, $t1, 1
    sw   $t1, t_fails
    jr   $ra
t_report_ok:
    la   $a0, t_pass
    li   $v0, 4
    syscall
    jr   $ra

# ---------------------------------------------------------------------
# t_copy16: copy 16 bytes.  in: $a0 = src, $a1 = dst
# ---------------------------------------------------------------------
t_copy16:
    li   $t0, 0
t_copy16_loop:
    addu $t1, $a0, $t0
    lbu  $t2, 0($t1)
    addu $t1, $a1, $t0
    sb   $t2, 0($t1)
    addiu $t0, $t0, 1
    slti $t3, $t0, 16
    bne  $t3, $zero, t_copy16_loop
    jr   $ra

# ---------------------------------------------------------------------
# t_print_hex16: print 16 bytes as 32 hex chars + newline.  in: $a0 = addr
# ---------------------------------------------------------------------
t_print_hex16:
    move $t4, $a0
    li   $t5, 0
t_ph_loop:
    addu $t0, $t4, $t5
    lbu  $t1, 0($t0)
    srl  $t2, $t1, 4
    andi $t3, $t1, 0x0f
    la   $t6, t_hexchars
    addu $t7, $t6, $t2
    lbu  $t7, 0($t7)
    sb   $t7, t_hexbuf
    addu $t7, $t6, $t3
    lbu  $t7, 0($t7)
    la   $t8, t_hexbuf
    sb   $t7, 1($t8)
    move $a0, $t8
    li   $v0, 4
    syscall
    addiu $t5, $t5, 1
    slti $t0, $t5, 16
    bne  $t0, $zero, t_ph_loop
    la   $a0, t_nl
    li   $v0, 4
    syscall
    jr   $ra

# ---------------------------------------------------------------------
# t_check_block: compare 16 bytes, report PASS/FAIL (hex shown on FAIL)
# in: $a0 = test name, $a1 = actual addr, $a2 = expected addr
# ---------------------------------------------------------------------
t_check_block:
    addiu $sp, $sp, -16
    sw   $ra, 12($sp)
    sw   $s0, 8($sp)
    sw   $s1, 4($sp)
    sw   $s2, 0($sp)
    move $s0, $a0
    move $s1, $a1
    move $s2, $a2
    li   $t9, 1
    li   $t0, 0
t_cb_loop:
    addu $t1, $s1, $t0
    addu $t2, $s2, $t0
    lbu  $t3, 0($t1)
    lbu  $t4, 0($t2)
    beq  $t3, $t4, t_cb_same
    li   $t9, 0
t_cb_same:
    addiu $t0, $t0, 1
    slti $t5, $t0, 16
    bne  $t5, $zero, t_cb_loop
    bne  $t9, $zero, t_cb_report
    la   $a0, t_got              # mismatch: show both blocks
    li   $v0, 4
    syscall
    move $a0, $s1
    jal  t_print_hex16
    la   $a0, t_want
    li   $v0, 4
    syscall
    move $a0, $s2
    jal  t_print_hex16
    li   $t9, 0
t_cb_report:
    move $a0, $s0
    move $a1, $t9
    jal  t_report
    lw   $s2, 0($sp)
    lw   $s1, 4($sp)
    lw   $s0, 8($sp)
    lw   $ra, 12($sp)
    addiu $sp, $sp, 16
    jr   $ra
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
# ---------------------------------------------------------------
# AES tables. Generated from the GF(2^8) definition and verified against
# an independent AES implementation. Re-check against FIPS-197 Fig. 7 / Sec. 5.2.
# Paste into src/data.asm (or keep as src/aes_tables.asm in the build order).
# ---------------------------------------------------------------
.data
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
