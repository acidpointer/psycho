; Retail PE32 scene math. From this directory, regenerate with
; nasm -f bin math.asm -o ../../scene_signatures/math/math_code.bin
; All branch targets are relative. VSTART preserves their native addresses.
; Windows end at the original continuation. No executable memory is allocated.
BITS 32

; Keep the exact x87 dot product order, two registers deep at most.
; EAX = left matrix, EDX = right matrix. No extra rounding.
%macro dot 2
    fld dword [eax+%1]
    fmul dword [edx+%2]
    fld dword [eax+%1+4]
    fmul dword [edx+%2+12]
    faddp st1, st0
    fld dword [eax+%1+8]
    fmul dword [edx+%2+24]
    faddp st1, st0
%endmacro

section .matrix align=1 vstart=0x43f8e3
    mov eax, [ebp-0x28]
    mov edx, [ebp+12]
    ; Native column-major evaluation into the original row-major temporary.
%assign col 0
%rep 3
%assign row 0
%rep 3
    dot 12*row, 4*col
    fstp dword [ebp-0x24+12*row+4*col]
%assign row row+1
%endrep
%assign col col+1
%endrep
    ; Bit copies only. Never read or write beyond the nine words.
    mov edi, [ebp+8]
    movups xmm0, [ebp-0x24]
    movups xmm1, [ebp-0x14]
    mov edx, [ebp-4]
    movups [edi], xmm0
    movups [edi+16], xmm1
    mov [edi+32], edx
    jmp 0x43fa6d
    times 0x18a-($-$$) nop

section .rotation align=1 vstart=0x62c279
    ; The hidden matrix result is the rotation of the local transform.
    ; Preserve the native call instruction and its return address.
    lea eax, [ebp-0x34]
    push eax
    mov ecx, [ebp-0x80]
    call 0x43f8d0
    jmp short 0x62c291
    times 0x18-($-$$) nop

section .translation align=1 vstart=0x62c2bc
    ; Reuse the result's translation slot. Both operands stay live and
    ; disjoint until the original addition and its constructor have returned.
    lea edx, [ebp-0x10]
    push edx
    mov ecx, [ebp-0x80]
    add ecx, 36
    call 0x439e90
    ; Publish the thirteen words only after the final input read.
    mov eax, [ebp+8]
    movups xmm0, [ebp-0x34]
    movups xmm1, [ebp-0x24]
    movups xmm2, [ebp-0x14]
    mov edx, [ebp-4]
    movups [eax], xmm0
    movups [eax+16], xmm1
    movups [eax+32], xmm2
    mov [eax+48], edx
    times 0x30-($-$$) nop
