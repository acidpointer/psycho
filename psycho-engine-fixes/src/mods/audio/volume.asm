; nasm -f bin volume.asm -o volume.bin
bits 32

; Signed attenuation in hundredths of a decibel. The native x87
; conversion between the two windows retains its control word and scale.
%macro clamp_level 0
    mov ecx, -10000
    mov edx, -1
    cmp eax, ecx
    cmovl eax, ecx
    cmp eax, edx
    cmovg eax, edx
%endmacro

section .primary align=1 vstart=0xaed805
    mov eax, [ebp-8]
    clamp_level
    mov [ebp-8], eax
    jmp short 0xaed83e
    times 0x39-($-$$) nop

section .secondary align=1 vstart=0xaed85f
    mov eax, [ebp-0x48]
    add eax, [ebp-8]
    clamp_level
    mov [ebp-12], eax
    mov eax, [ebp-0x1c]
    test dword [eax+0x10], 0x400
    jnz near 0xaed930
    jmp short 0xaed8c0
    times 0x61-($-$$) nop
