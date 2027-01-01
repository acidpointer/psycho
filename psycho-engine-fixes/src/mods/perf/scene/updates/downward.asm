; nasm -f bin downward.asm -o downward.bin
; NiNode::UpdateDownwardPass. EDI=node, EBP=update, EBX=slot.
bits 32
section .first align=1 vstart=0xa5dd96
first:
    movzx esi, word [edi+0xa6]
    mov eax, [edi+0x30]
    xor ebx, ebx
    mov [esp+0x18], esi
    bt eax, 19
    jnc near 0xa5de6b
    and al, 1
    or [esp+0x1c], al
    test ah, 0x20
    jnz near 0xa5de5e
    mov ecx, [edi+0x20]
    jecxz .start
    fldz
    fstp dword [ecx+12]
.start:
    test esi, esi
    jz short 0xa5de19
.next:
    ; A callback can change the slot array. Do not retain the base or
    ; reuse the hinted child on the next iteration.
    lea edx, [edi+0x70]
    movzx ecx, word [edx+0x36]
    mov edx, [edx+0x30]
    mov esi, [edx+ebx*4]
    lea eax, [ebx+4]
    cmp eax, ecx
    jae .dispatch
    mov eax, [edx+eax*4]
    prefetcht0 [eax]
    prefetcht0 [eax+0x68]
.dispatch:
    test esi, esi
    jz .advance
    mov ecx, esi
    mov eax, [ecx]
    push dword [esp+0x1c]
    push ebp
    times 0xa5ddf9-0xa5dd96-($-$$) nop
    call [eax+0xa4]
    mov eax, [esi+0x20]
    test eax, eax
    jz .advance
    fldz
    fcomp dword [eax+12]
    fnstsw ax
    test ah, 0x44
    jp short 0xa5de21
.advance:
    inc ebx
    cmp ebx, [esp+0x18]
    jb .next

section .remaining align=1 vstart=0xa5de65
remaining:
    ; Seeded and invalidated bounds already own the flags and index.
    cmp ebx, esi
    jae short 0xa5dec6
    jmp .loop
    ; Bit 19 clear. Empty nodes need neither a bound nor child setup.
    test esi, esi
    jz short 0xa5dec6
    and al, 1
    or [esp+0x1c], al
.loop:
    mov edx, [edi+0xa0]
    mov ecx, [edx+ebx*4]
    jecxz .advance
    mov esi, ecx
    mov eax, [ecx]
    push dword [esp+0x1c]
    push ebp
    times 0xa5de89-0xa5de65-($-$$) nop
    call [eax+0xa4]
    ; The virtual call may have changed both flags.
    mov eax, [edi+0x30]
    and eax, 0x82000
    cmp eax, 0x80000
    jne .advance
    mov esi, [esi+0x20]
    test esi, esi
    jz .advance
    fldz
    fcomp dword [esi+12]
    fnstsw ax
    test ah, 0x44
    jnp .advance
    mov ecx, [edi+0x20]
    push esi
    db 0x0f, 0x1f, 0x44, 0x00, 0x00  ; five-byte NOP retains the native merge PC
    call 0xa7f3f0
.advance:
    inc ebx
    cmp ebx, [esp+0x18]
    jb .loop
