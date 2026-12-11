# =====================================================================
# tests/test_aes.asm  --  AES known-answer tests (Person A)
#
# Tests, in order:
#   1. xtime spot checks
#   2. AES-128 known answer (FIPS-197 C.1)  -> first checkpoint
#   3. AES-256 known answer (FIPS-197 C.3)  -> uses key_expansion (contract signature)
#   4. $s registers and $sp preserved across key_expansion + aes_encrypt_block
#
# Must be assembled together with src/aes.asm and the tables (sbox, rcon);
# build_test_aes.sh does the joining. All labels here start with t_ so
# they cannot collide with the project's own labels.
# =====================================================================

.data
t_key128: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
t_key256: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
          .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
t_pt:     .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
t_exp128: .byte 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
t_exp256: .byte 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
.align 2
t_rk:     .space 240
t_state:  .space 16
t_fails:  .word 0
t_saved_sp: .word 0
t_hexbuf: .asciiz "00"
t_hexchars: .ascii "0123456789abcdef"

t_banner: .asciiz "=== AES tests (Person A) ===\n"
t_n_xt:   .asciiz "xtime(0x57)=0xae, xtime(0xae)=0x47, xtime(0x80)=0x1b"
t_n_128:  .asciiz "AES-128 FIPS-197 C.1"
t_n_256:  .asciiz "AES-256 FIPS-197 C.3"
t_n_reg:  .asciiz "s-registers and sp preserved"
t_got:    .asciiz "  got:      "
t_want:   .asciiz "  expected: "
t_pass:   .asciiz ": PASS\n"
t_fail:   .asciiz ": FAIL\n"
t_nl:     .asciiz "\n"
t_all_ok: .asciiz "ALL TESTS PASSED\n"
t_some_bad: .asciiz "SOME TESTS FAILED\n"

.text
main:
    la   $a0, t_banner
    li   $v0, 4
    syscall

    # ---------------- Test 1: xtime ----------------
    li   $t9, 1                  # t9 = all-good flag for this test
    li   $a0, 0x57
    jal  xtime
    li   $t0, 0xae
    bne  $v0, $t0, t1_bad
    li   $a0, 0xae
    jal  xtime
    li   $t0, 0x47
    bne  $v0, $t0, t1_bad
    li   $a0, 0x80
    jal  xtime
    li   $t0, 0x1b
    bne  $v0, $t0, t1_bad
    j    t1_report
t1_bad:
    li   $t9, 0
t1_report:
    la   $a0, t_n_xt
    move $a1, $t9
    jal  t_report

    # ---------------- Test 2: AES-128 ----------------
    la   $a0, t_key128
    la   $a1, t_rk
    li   $a2, 4                  # Nk = 4 -> AES-128
    jal  key_expansion_nk
    la   $a0, t_pt
    la   $a1, t_state
    jal  t_copy16
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    la   $a0, t_n_128
    la   $a1, t_state
    la   $a2, t_exp128
    jal  t_check_block

    # ---------------- Test 3 + 4: AES-256 with register check ----------------
    la   $a0, t_pt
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
    sw   $sp, t_saved_sp         # remember sp (a $t register would be overwritten)
    la   $a0, t_key256
    la   $a1, t_rk
    jal  key_expansion           # the contract signature (AES-256)
    la   $a0, t_state
    la   $a1, t_rk
    jal  aes_encrypt_block
    # check s registers now, before anything else touches them
    li   $t9, 1
    li   $t0, 0xA5A50001
    bne  $s0, $t0, t4_bad
    li   $t0, 0xA5A50002
    bne  $s1, $t0, t4_bad
    li   $t0, 0xA5A50003
    bne  $s2, $t0, t4_bad
    li   $t0, 0xA5A50004
    bne  $s3, $t0, t4_bad
    li   $t0, 0xA5A50005
    bne  $s4, $t0, t4_bad
    li   $t0, 0xA5A50006
    bne  $s5, $t0, t4_bad
    li   $t0, 0xA5A50007
    bne  $s6, $t0, t4_bad
    li   $t0, 0xA5A50008
    bne  $s7, $t0, t4_bad
    lw   $t0, t_saved_sp
    bne  $sp, $t0, t4_bad
    j    t4_done
t4_bad:
    li   $t9, 0
t4_done:
    move $s0, $t9                # park the result across the next calls
    la   $a0, t_n_256
    la   $a1, t_state
    la   $a2, t_exp256
    jal  t_check_block
    la   $a0, t_n_reg
    move $a1, $s0
    jal  t_report

    # ---------------- Summary ----------------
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
# t_report: print "<name>: PASS/FAIL" and count failures
# in: $a0 = name string, $a1 = 1 if passed else 0
# ---------------------------------------------------------------------
t_report:
    move $t0, $a1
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
# t_check_block: print got/expected, compare 16 bytes, report PASS/FAIL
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
    la   $a0, t_got
    li   $v0, 4
    syscall
    move $a0, $s1
    jal  t_print_hex16
    la   $a0, t_want
    li   $v0, 4
    syscall
    move $a0, $s2
    jal  t_print_hex16
    li   $t9, 1                  # compare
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
    move $a0, $s0
    move $a1, $t9
    jal  t_report
    lw   $s2, 0($sp)
    lw   $s1, 4($sp)
    lw   $s0, 8($sp)
    lw   $ra, 12($sp)
    addiu $sp, $sp, 16
    jr   $ra
