# ============================================================
# aes_stub.asm  (Person B, TEMPORARY)
# Stand-in so the demo runs before Person A's real AES is ready.
# NOT encryption. build.sh uses this only for `demo-stub`.
# Same names and signatures as src/aes.asm, so the real file
# drops in with no changes to main.asm.
# ============================================================
        .text

# key_expansion($a0 = 32-byte key, $a1 = round_keys)
# Stub: copies the 32-byte key into the start of round_keys.
key_expansion:
        li    $t0, 0
ke_loop:
        slti  $t4, $t0, 32
        beq   $t4, $zero, ke_done
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        addu  $t3, $a1, $t0
        sb    $t2, 0($t3)
        addiu $t0, $t0, 1
        j     ke_loop
ke_done:
        jr    $ra

# aes_encrypt_block($a0 = 16-byte state, $a1 = round_keys)
# Stub: XORs the state with the first 16 bytes of round_keys, in place.
aes_encrypt_block:
        li    $t0, 0
aeb_loop:
        slti  $t4, $t0, 16
        beq   $t4, $zero, aeb_done
        addu  $t1, $a0, $t0
        lbu   $t2, 0($t1)
        addu  $t3, $a1, $t0
        lbu   $t5, 0($t3)
        xor   $t2, $t2, $t5
        sb    $t2, 0($t1)
        addiu $t0, $t0, 1
        j     aeb_loop
aeb_done:
        jr    $ra
