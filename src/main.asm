# ============================================================
# main.asm  (Person B)  Final Project I prototype demo
# Flow: read message -> show plaintext -> wait -> encrypt ->
#       store ciphertext -> wipe plaintext -> show memory again
# main is the first code in the built file, so MARS starts here
# whether or not "initialize PC to global main" is ticked.
# ============================================================
        .data
m_prompt:  .asciiz "Enter message (max 16 characters): "
m_before:  .asciiz "\nPlaintext now in input_buf (open Data Segment, find input_buf):\n"
m_wait:    .asciiz "Waiting... take your 'before' screenshot now.\n"
m_enc:     .asciiz "Encrypting and storing ciphertext in cipher_buf...\n"
m_after:   .asciiz "\nAfter wipe, input_buf (first 16 bytes):\n"
m_cipher:  .asciiz "cipher_buf (stored ciphertext):\n"
m_done:    .asciiz "Done. Take your 'after' screenshot of the Data Segment.\n"

        .text
        .globl main
main:
        li    $v0, 4
        la    $a0, m_prompt
        syscall

        la    $a0, input_buf
        li    $a1, 16
        jal   read_message
        la    $a0, input_buf
        jal   pad_block

        li    $v0, 4
        la    $a0, m_before
        syscall
        la    $a0, input_buf
        li    $a1, 16
        jal   print_hex

        li    $v0, 4
        la    $a0, m_wait
        syscall
        li    $a0, WAIT_SECONDS
        jal   wait_seconds

        li    $v0, 4
        la    $a0, m_enc
        syscall
        la    $a0, input_buf          # state = copy of plaintext
        la    $a1, state
        li    $a2, 16
        jal   copy_bytes
        la    $a0, proto_key
        la    $a1, round_keys
        jal   key_expansion
        la    $a0, state
        la    $a1, round_keys
        jal   aes_encrypt_block
        la    $a0, state              # keep only the ciphertext
        la    $a1, cipher_buf
        li    $a2, 16
        jal   copy_bytes

        la    $a0, input_buf          # wipe every readable copy
        li    $a1, 64
        jal   wipe
        la    $a0, state
        li    $a1, 16
        jal   wipe

        li    $v0, 4
        la    $a0, m_after
        syscall
        la    $a0, input_buf
        li    $a1, 16
        jal   print_hex
        li    $v0, 4
        la    $a0, m_cipher
        syscall
        la    $a0, cipher_buf
        li    $a1, 16
        jal   print_hex

        li    $v0, 4
        la    $a0, m_done
        syscall
        li    $v0, 10
        syscall
