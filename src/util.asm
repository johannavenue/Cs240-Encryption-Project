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
