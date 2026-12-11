# ============================================================
# test_wipe.asm  (Person B)  Checks that wipe() zeroes exactly
# the requested range. Build with: ./build.sh test_wipe
# ============================================================
        .data
t_pass:  .asciiz "PASS: wipe\n"
t_fail1: .asciiz "FAIL: wipe left a nonzero byte inside the range\n"
t_fail2: .asciiz "FAIL: wipe changed a byte outside the range\n"

        .text
        .globl main
main:
        la    $t0, input_buf          # fill all 64 bytes with 0xAA
        li    $t1, 0
        li    $t2, 0xAA
tw_fill:
        slti  $t3, $t1, 64
        beq   $t3, $zero, tw_run
        addu  $t4, $t0, $t1
        sb    $t2, 0($t4)
        addiu $t1, $t1, 1
        j     tw_fill
tw_run:
        la    $a0, input_buf
        li    $a1, 32                 # wipe only the first 32 bytes
        jal   wipe
        la    $t0, input_buf
        li    $t1, 0
tw_in:
        slti  $t3, $t1, 32
        beq   $t3, $zero, tw_out_init
        addu  $t4, $t0, $t1
        lbu   $t5, 0($t4)
        bne   $t5, $zero, tw_bad1
        addiu $t1, $t1, 1
        j     tw_in
tw_out_init:
        li    $t2, 0xAA
tw_out:
        slti  $t3, $t1, 64
        beq   $t3, $zero, tw_ok
        addu  $t4, $t0, $t1
        lbu   $t5, 0($t4)
        bne   $t5, $t2, tw_bad2
        addiu $t1, $t1, 1
        j     tw_out
tw_ok:
        li    $v0, 4
        la    $a0, t_pass
        syscall
        j     tw_exit
tw_bad1:
        li    $v0, 4
        la    $a0, t_fail1
        syscall
        j     tw_exit
tw_bad2:
        li    $v0, 4
        la    $a0, t_fail2
        syscall
tw_exit:
        li    $v0, 10
        syscall
