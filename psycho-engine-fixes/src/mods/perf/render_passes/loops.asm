; nasm -f bin loops.asm -o loops.bin
; All fragments use the native frame. No calls into the DLL.
bits 32
section .groups align=1 vstart=0xb640a8
    mov ecx, [esi+0x18c]
    mov edi, [ebp+edi*4]
    mov ebp, [esp+0x28]
    mov ebx, [ebp+0x20]
    xor edx, edx
    cmp ecx, 1
    je .group
    mov eax, [edi+0x2bc]
    ; A second group cycle needs one subtraction. Larger indices and
    ; a zero group count keep the unsigned divide, including its fault.
    mov edx, eax
    sub edx, ecx
    cmovb edx, eax
    cmp edx, ecx
    jae .wrap
.group:
    mov edx, [esi+edx*4+0x174]
    cmp dword [edx+0x34], 0
    jle .inactive
    cmp byte [edx+0x38], 0
    je .inactive
    test bh, 2
    jnz .done
.change:
    mov dword [ebp+0x38], 0
    xor dword [ebp+0x20], 0x200
    mov eax, [ebp+0x3c]
    test eax, eax
    jz .done
    mov dword [eax+0x10], 0
    jmp .done
.wrap:
    xor edx, edx
    div ecx
    jmp .group
    times 0x8e-7-($-$$) nop
.inactive:
    test bh, 2
    jnz .change
.done:
    xor ebx, ebx

section .commands align=1 vstart=0xb64161
    mov edx, eax
    mov [esp+0x10], eax
    test eax, eax
    jz .flags
    mov eax, [edx+0x10]
.flags:
    cmp byte [esi+0x85], 0
    je .clear
    test byte [ebp+0x24], 0x40
    jnz .ready
.toggle:
    mov [ebp+0x38], ebx
    xor dword [ebp+0x24], 0x40
    jmp .ready
    times 0x4f-20-($-$$) nop
.clear:
    test byte [ebp+0x24], 0x40
    jnz .toggle
.ready:
    test eax, eax
    jz near 0xb643ef
    xor ecx, ecx
    mov [esp+0x1c], ecx

section .drain align=1 vstart=0xb9a2a6
    ; The draw can replace both the bucket and the storage.
    mov ecx, [ebp]
    mov eax, [edi+8]
    lea ecx, [ecx+ecx*4]
    add eax, esi
    lea ecx, [eax+ecx*4]
    mov edx, [ecx+4]
    add esp, 20
    dec dword [eax+0x64]
    test edx, edx
    jz near 0xb9a347
    ; Publish the successor as soon as it is known. Nothing can
    ; observe the queue until the native splice has finished.
    mov ebx, [edx]
    mov [ecx+4], ebx
    mov eax, [ecx+12]
    cmp edx, [ecx+8]
    je .tail
.splice:
    test eax, eax
    jz .first
    mov [eax+4], edx
.first:
    mov [edx], eax
    mov [ecx+12], edx
    dec dword [ecx+16]
    test ebx, ebx
    jz short 0xb9a347
    mov eax, [ebx+8]
    mov dword [ebx+4], 0
    test eax, eax
    jnz short 0xb9a280
    jmp short 0xb9a347
.tail:
    mov dword [ecx+8], 0
    jmp .splice
    times 0x93-($-$$) nop

section .submit align=1 vstart=0xb9a280
    ; Both the native and revised drains enter with EAX=pass. Read
    ; the key pointer after the kind check and before building the
    ; five cdecl arguments. Rebase the frame offsets after each push.
    mov cl, [esp+0x13]
    cmp [eax+7], cl
    jne near 0xb9a339
    mov edx, [esp+0x20]
    push strict dword 0
    push dword [esp+0x30]
    push dword [esp+0x1c]
    push dword [edx]
    push eax
    times 0x21-($-$$) nop
