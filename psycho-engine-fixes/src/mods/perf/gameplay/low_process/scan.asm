; nasm -f bin scan.asm -o scan.bin
; Concatenated in patch order. Each section runs at its own retail VA.
; The entry call uses the native volatile registers, including XMM.
bits 32
section .setup align=1 vstart=0x96b0c0
; Both paths overwrite the initial list bound before reading it. Sleeping
; scans never consult the deadline. Keep the full native setup otherwise.
    cmp byte [ebp+0xc], 0
    jne short 0x96b110
    nop

section .list align=1 vstart=0x96b180
; The native backedge at 96B37B targets .next with the published cursor
; still in EDX. Reload the current slot every time, including after callbacks.
list:
    jmp short first
.next:
    mov [ebp-0x3c], edx
.check:
    cmp edx, [ebp-0x24]
    jae .done
    cmp byte [ebp-0x35], 0
    jne .done
    mov ecx, [ebp-0x6c]
    mov eax, [ecx+8]
    mov ecx, [eax+edx*4]
    mov [ebp-0x20], ecx
    cmp edx, [ebp-0x2c]
    jae short check_actor
    ; The inverse of five modulo 2^32 maps exactly the multiples of
    ; five to [0, UINT_MAX/5]. The expiring entry still runs.
    imul eax, edx, 0xcccccccd
    cmp eax, 0x33333333
    ja short check_actor
    jmp short 0x96b1cd
.done:
    jmp 0x96b380

; ECX and EDX pass the hour and elapsed bits to recent_span once.
; The list tail was copied from -28 to -24 before entry. Its old
; slot stays unused for the rest of this frame, including callbacks.
first:
    mov ecx, [ebp-0x14]
    mov edx, [ebp+8]
    ; Pin the rel32 slot filled by windows::actor_loop at 96B1BC.
    times 0x3c-($-$$) nop
    call $+5
    mov [ebp-0x28], eax
    ; Expiry only stops the next iteration. The final slot has none.
    ; An empty list exits at list.check before using the decremented end.
    mov eax, [ebp-0x24]
    dec eax
    jmp short timer_limit
    times 0x4d-($-$$) nop

section .actor align=1 vstart=0x96b1ed
; QPC clobbers both registers. Other paths enter at check_actor.
    mov edx, [ebp-0x3c]
    mov ecx, [ebp-0x20]
check_actor:
    test ecx, ecx
    jz short advance
    mov eax, [ecx+0x68]
    test eax, eax
    jz short advance
    mov [ebp-0x30], eax
    mov ecx, [ecx+8]
    test ecx, 0x200000
    jnz near 0x96b372
    test cx, 0x820
    jnz short 0x96b24a
    ; The verified global check at 96B25B only clobbers EAX.
    mov ecx, eax
    cmp dword [eax+0x28], 3
    je short 0x96b25b
    jmp short 0x96b24a

; A wrapped difference fails the unsigned bound. Rejoin the original
; x87 store and comparisons with the same hour, without rereading it.
check_hour:
    cmp ecx, [ebp-0x28]
    jb near 0x96b372
    mov [ebp-0x48], eax
    fld dword [ebp-0x48]
    jmp short 0x96b285
advance:
    jmp 0x96b372

; One exclusive limit replaces the per-slot sleep test. Cleanup first
; initializes its iterator at [EBP-2C] after leaving the scan (96B383).
timer_limit:
    cmp byte [ebp+0xc], 0
    je .save
    xor eax, eax
.save:
    mov [ebp-0x2c], eax
    mov edx, [ebp-0x3c]
    jmp near list.check
    times 0x5d-($-$$) nop

section .hour align=1 vstart=0x96b26a
    mov eax, [ebp-0x20]
    cmp byte [eax+0x87], 0
    je near 0x96b367
    ; Only the current actor is readable. The integer distance is in
    ; binary32 encodings, independent of the x87 and MXCSR controls.
    mov eax, [ecx+0x20]
    mov ecx, [ebp-0x14]
    sub ecx, eax
    jmp short check_hour
    times 0x1b-($-$$) nop
