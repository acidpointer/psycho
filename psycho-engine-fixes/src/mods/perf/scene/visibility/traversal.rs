//! Ordinary camera sphere tests and child traversal. The engine still owns
//! compound programs and callback lifetime. Keep the original argument frame
//! for each bridge, one stack-local mask per recursive test and no cache.
use super::{c_void, naked_asm};
use crate::mods::perf::occlusion_planes;

// C4EF7E is reached only in the ordinary sphere branch of BSCullingProcess.
// The caller has already saved the object and culler in its EBP frame.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn scene_sphere() {
    naked_asm!("mov edx,[ebp+8]","mov ecx,[ebp-0xc]","call {sphere}",
        "jmp dword ptr [{after}]",sphere=sym sphere,after=sym super::AFTER_SCENE)
}

// A69671 keeps the object in ECX, culler in ESI. A zero mask still admits
// objects without reading bounds. Return through the original POP ESI.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn base_sphere() {
    naked_asm!("cmp dword ptr [esi+0x8c],0","jne 2f","jmp dword ptr [{admit}]",
        "2:","mov edx,ecx","mov ecx,esi","call {sphere}",
        "jmp dword ptr [{after}]",sphere=sym sphere,admit=sym super::ADMIT_BASE,after=sym super::AFTER_BASE)
}

// ECX=culler, EDX=object. The bound and plane array have no intervening
// callbacks until OnVisible. Enumerate active low bits in ascending order.
// Reproduce 4B6190/4B6160/4B6100 including both f32 roundings, ordered
// comparisons and unordered branches. Publish the reduced mask to children,
// then restore even if the callback mutated it.
#[unsafe(naked)]
unsafe extern "fastcall" fn sphere(_culler: *mut c_void, _object: *mut c_void) {
    naked_asm!(
        "push ebx",
        "mov ebx,[edx+0x20]",
        "test ebx,ebx",
        "jz 8f",
        "fldz",
        "fcomp dword ptr [ebx+12]",
        "fnstsw ax",
        "test ah,0x44",
        "jnp 8f",
        "push esi",
        "push edi",
        "push ebp",
        "mov ebp,ecx",
        "push edx",
        "mov esi,[ebp+0x8c]",
        "push esi",
        "sub esp,4",
        "and esi,63",
        "jz 6f",
        "2:",
        "bsf ecx,esi",
        "mov edi,ecx",
        "shl edi,4",
        "lea edi,[ebp+edi+0x2c]",
        "fld dword ptr [edi]",
        "fmul dword ptr [ebx]",
        "fld dword ptr [edi+4]",
        "fmul dword ptr [ebx+4]",
        "faddp",
        "fld dword ptr [edi+8]",
        "fmul dword ptr [ebx+8]",
        "faddp",
        "fstp dword ptr [esp]",
        "fld dword ptr [esp]",
        "fsub dword ptr [edi+12]",
        "fstp dword ptr [esp]",
        // 4B617B already rounded the distance to f32. The immediately
        // repeated FLD/FSTP at the caller has no further rounding effect.
        // Compare -radius >= distance and distance >= radius directly.
        // FCOMIP sets CF on unordered, so neither ordered test succeeds.
        "fld dword ptr [esp]",
        "fld dword ptr [ebx+12]",
        "fchs",
        "fcomip st(0),st(1)",
        "fstp st(0)",
        "jae 7f",
        "fld dword ptr [ebx+12]",
        "fld dword ptr [esp]",
        "fcomip st(0),st(1)",
        "fstp st(0)",
        "jb 5f",
        "btr dword ptr [ebp+0x8c],ecx",
        "5:",
        "lea eax,[esi-1]",
        "and esi,eax",
        "jnz 2b",
        "6:",
        "mov ecx,[esp+8]",
        "mov eax,[ecx]",
        "push ebp",
        "call dword ptr [eax+0xd4]",
        "7:",
        "mov eax,[esp+4]",
        "mov [ebp+0x8c],eax",
        "add esp,12",
        "pop ebp",
        "pop edi",
        "pop esi",
        "8:",
        "pop ebx",
        "ret",
    )
}

// Each admitted vtable originally dispatches to A5DBE0. For a scoped
// exterior parent that exact method owns the EDI/ESI child hook.
// Otherwise inline A59E00, reloading both the child array and the current
// virtual culler after callbacks. Only dispatched children pay for a
// lookahead hint, bounded by both the original and current array sizes.
#[unsafe(naked)]
pub(super) unsafe extern "thiscall" fn on_visible(_node: *mut c_void, _culler: *mut c_void) {
    naked_asm!(
        "cmp ecx,[{parent}]","je 9f",
        "mov eax,[ecx+0x20]","test eax,eax","jz 8f",
        "fldz","fcomp dword ptr [eax+12]","fnstsw ax","test ah,0x44","jnp 8f",
        "push ebx","push esi","push edi","push ebp",
        "mov edi,ecx","mov ebp,[esp+20]","movzx ebx,word ptr [edi+0xa6]",
        "xor esi,esi","test ebx,ebx","jz 7f",
        "3:","mov edx,[edi+0xa0]","mov eax,[edx+esi*4]","test eax,eax","jz 5f",
        "test byte ptr [eax+0x30],1","jnz 5f",
        "lea ecx,[esi+8]","cmp ecx,ebx","jae 4f",
        "cmp cx,[edi+0xa6]","jae 4f","mov edx,[edx+ecx*4]","prefetcht0 [edx+0x30]",
        "4:","mov edx,[ebp]","mov ecx,ebp","push eax","call dword ptr [edx+0x44]",
        "5:","inc esi","cmp esi,ebx","jb 3b",
        "7:","pop ebp","pop edi","pop esi","pop ebx","8:","ret 4",
        "9:","jmp dword ptr [{native}]",
        parent=sym occlusion_planes::EXTERIOR_PARENT, native=sym super::NATIVE_NODE,
    )
}

// The three fade branches call NiNode directly. Keep the caller's ESI and
// use its own culler stack slot without disturbing pending x87 temporaries.
macro_rules! fade {
    ($name:ident,$arg:literal,$exit:ident) => {
        #[unsafe(naked)]
        pub(super) unsafe extern "C" fn $name() {
            naked_asm!("push dword ptr [esp+{arg}]","mov ecx,esi","call {visit}",
                "jmp dword ptr [{exit}]",
                arg=const $arg,visit=sym on_visible,exit=sym super::$exit)
        }
    }
}
fade!(fade_first, 0x1c, AFTER_FIRST);
fade!(fade_middle, 0x24, AFTER_MIDDLE);
fade!(fade_last, 0x1c, AFTER_LAST);

// C46F60 has a different contract from NiNode. Check population first.
// Mode 4 forces the virtual shape test without updating its cached result.
// On an ordinary cache miss reload the shape *after* the virtual call.
// Reload the child extent each time, and restore mode after recursion.
#[unsafe(naked)]
pub(super) unsafe extern "thiscall" fn multi_bound(_node: *mut c_void, _culler: *mut c_void) {
    naked_asm!(
        "cmp word ptr [ecx+0xa8],0",
        "je 9f",
        "push edi",
        "push esi",
        "push ebx",
        "push ebp",
        "mov edi,ecx",
        "mov ebp,[esp+20]",
        "mov ebx,[ebp+0x90]",
        "cmp ebx,3",
        "je 5f",
        "cmp ebx,1",
        "je 4f",
        "mov eax,[edi+0xac]",
        "test eax,eax",
        "jz 4f",
        "mov ecx,[eax+12]",
        "cmp ebx,4",
        "je 2f",
        "mov eax,[ecx+8]",
        "test eax,eax",
        "jz 2f",
        "cmp eax,1",
        "je 4f",
        "jmp 8f",
        "2:",
        "lea eax,[ebp+0x2c]",
        "push eax",
        "mov edx,[ecx]",
        "call dword ptr [edx+0x9c]",
        "cmp ebx,4",
        "je 3f",
        "mov edx,[edi+0xac]",
        "mov ecx,[edx+12]",
        "cmp al,1",
        "sbb edx,edx",
        "neg edx",
        "inc edx",
        "mov [ecx+8],edx",
        "3:",
        "test al,al",
        "jz 8f",
        "4:",
        "mov eax,[edi+0xb0]",
        "mov [ebp+0x90],eax",
        "5:",
        "xor esi,esi",
        "6:",
        "movzx ecx,word ptr [edi+0xa6]",
        "cmp esi,ecx",
        "jae 7f",
        "mov eax,[edi+0xa0]",
        "mov eax,[eax+esi*4]",
        "inc esi",
        "test eax,eax",
        "jz 6b",
        "test byte ptr [eax+0x30],1",
        "jnz 6b",
        "mov ecx,ebp",
        "mov edx,[ecx]",
        "push eax",
        "call dword ptr [edx+0x44]",
        "jmp 6b",
        "7:",
        "mov [ebp+0x90],ebx",
        "8:",
        "pop ebp",
        "pop ebx",
        "pop esi",
        "pop edi",
        "9:",
        "ret 4"
    )
}
