//! D3D9 readback tests for object lighting and its contribution to bloom.
//!
//! The tests render native package bytecode and the shipped PBR replacement
//! with identical inputs. Bloom cases then run both images through the
//! shipped bloom shader. Assertions are made only on GPU pixels.

use super::super::{ShaderStage, object_template_id, object_template_source};
use libpsycho::os::windows::{
    directx9::{
        D3DBLEND_ONE, D3DCLEAR_TARGET, D3DCLEAR_ZBUFFER, D3DCMP_LESSEQUAL, D3DCULL_NONE,
        D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8, D3DFMT_A16B16G16R16F, D3DFMT_D24S8,
        D3DFVF_XYZ, D3DMULTISAMPLE_NONE, D3DPOOL_MANAGED, D3DPT_TRIANGLELIST,
        D3DRS_ALPHABLENDENABLE, D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE, D3DRS_DESTBLEND,
        D3DRS_SRCBLEND, D3DRS_ZENABLE, D3DRS_ZFUNC, D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU,
        D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER,
        D3DTADDRESS_CLAMP, D3DTEXF_NONE, D3DTEXF_POINT, D3DVIEWPORT9, Device9, Device9Ref,
        Surface9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

const TEST_SIZE: u32 = 32;
// Executable tokens from package 019 object LOD pair VS[0]/PS[2].
// The original CTAB comments are omitted.
const NATIVE_SUN_VERTEX: &[u32] = &[
    0xFFFE0200, 0x05000051, 0xA00F0004, 0x00000000, 0x3F800000, 0x00000000, 0x00000000, 0x0200001F,
    0x80000000, 0x900F0000, 0x0200001F, 0x80000006, 0x900F0001, 0x0200001F, 0x80000007, 0x900F0002,
    0x0200001F, 0x80000003, 0x900F0003, 0x0200001F, 0x80000005, 0x900F0004, 0x0200001F, 0x8000000A,
    0x900F0005, 0x03000009, 0xC0080000, 0xA0E40003, 0x90E40000, 0x03000008, 0x80010000, 0x90E40001,
    0xA0E40019, 0x03000008, 0x80020000, 0x90E40002, 0xA0E40019, 0x03000008, 0x80040000, 0x90E40003,
    0xA0E40019, 0x03000008, 0x80080000, 0x80E40000, 0x80E40000, 0x02000007, 0x80080000, 0x80FF0000,
    0x03000005, 0xE0070001, 0x80E40000, 0x80FF0000, 0x03000009, 0x80010000, 0xA0E40000, 0x90E40000,
    0x03000009, 0x80020000, 0xA0E40001, 0x90E40000, 0x03000009, 0x80040000, 0xA0E40002, 0x90E40000,
    0x03000008, 0x80080000, 0x80E40000, 0x80E40000, 0x02000001, 0xC0070000, 0x80E40000, 0x02000007,
    0x80010000, 0x80FF0000, 0x02000006, 0x80010000, 0x80000000, 0x03000002, 0x80010000, 0x81000000,
    0xA000000E, 0x02000006, 0x80020000, 0xA055000E, 0x03000005, 0x80010000, 0x80000000, 0x80550000,
    0x0300000B, 0x80010000, 0x80000000, 0xA0000004, 0x0300000A, 0x80010000, 0x80000000, 0xA0550004,
    0x03000002, 0x80010000, 0x81000000, 0xA0550004, 0x0200000F, 0x80010000, 0x80000000, 0x03000005,
    0x80010000, 0x80000000, 0xA0AA000E, 0x0200000E, 0xD0080001, 0x80000000, 0x02000001, 0xE0030000,
    0x90E40004, 0x02000001, 0xE0080001, 0xA0550004, 0x02000001, 0xD00F0000, 0x90E40005, 0x02000001,
    0xD0070001, 0xA0E4000F, 0x0000FFFF,
];
const NATIVE_SUN_LOD_PIXEL: &[u32] = &[
    0xFFFF0201, 0x05000051, 0xA00F0000, 0xBF000000, 0x00000000, 0x00000000, 0x00000000, 0x0200001F,
    0x80000000, 0xB0230000, 0x0200001F, 0x80000000, 0x90070000, 0x0200001F, 0x80000000, 0x900F0001,
    0x0200001F, 0x80000000, 0xB0670001, 0x0200001F, 0x90000000, 0xA00F0800, 0x0200001F, 0x90000000,
    0xA00F0801, 0x03000042, 0x802F0000, 0xB0E40000, 0xA0E40801, 0x03000042, 0x802F0001, 0xB0E40000,
    0xA0E40800, 0x03000002, 0x80070000, 0x80E40000, 0xA0000000, 0x03000002, 0x80270000, 0x80E40000,
    0x80E40000, 0x02000024, 0x80270002, 0x80E40000, 0x03000008, 0x80310000, 0x80E40002, 0xB0E40001,
    0x02000001, 0x80070002, 0xA0E40001, 0x04000004, 0x80270000, 0xA0E40003, 0x80000000, 0x80E40002,
    0x0300000B, 0x80270002, 0x80E40000, 0xA0550000, 0x03000005, 0x80270000, 0x80E40001, 0x90E40000,
    0x03000005, 0x80280001, 0x80FF0001, 0xA0FF0001, 0x03000005, 0x80270003, 0x80E40002, 0x80E40000,
    0x04000004, 0x80270000, 0x80E40002, 0x81E40000, 0x90E40001, 0x04000004, 0x80270001, 0x90FF0001,
    0x80E40000, 0x80E40003, 0x02000001, 0x802F0800, 0x80E40001, 0x0000FFFF,
];
// Exact native pixel bytecode extracted from the installed
// high-quality package. Embedding the affected helper rows keeps the
// GPU oracle independent of a local Fallout installation.
const NATIVE_2037: &[u32] = &[
    0xFFFF0201, 0x004BFFFE, 0x42415443, 0x0000001C, 0x000000F7, 0xFFFF0201, 0x00000005, 0x0000001C,
    0x20000100, 0x000000F0, 0x00000080, 0x00010002, 0x00060001, 0x00000090, 0x00000000, 0x000000A0,
    0x00040003, 0x00120001, 0x000000B0, 0x00000000, 0x000000C0, 0x00000003, 0x00020001, 0x000000B0,
    0x00000000, 0x000000C8, 0x00010003, 0x00060001, 0x000000B0, 0x00000000, 0x000000D2, 0x00030002,
    0x000E0002, 0x000000E0, 0x00000000, 0x69626D41, 0x43746E65, 0x726F6C6F, 0xABABAB00, 0x00030001,
    0x00040001, 0x00000001, 0x00000000, 0x65747441, 0x7461756E, 0x4D6E6F69, 0xAB007061, 0x000C0004,
    0x00010001, 0x00000001, 0x00000000, 0x65736142, 0x0070614D, 0x6D726F4E, 0x614D6C61, 0x53500070,
    0x6867694C, 0x6C6F4374, 0xAB00726F, 0x00030001, 0x00040001, 0x0000000A, 0x00000000, 0x325F7370,
    0x4D00625F, 0x6F726369, 0x74666F73, 0x29522820, 0x534C4820, 0x6853204C, 0x72656461, 0x6D6F4320,
    0x656C6970, 0x2E392072, 0x392E3332, 0x322E3934, 0x00383733, 0x05000051, 0xA00F0000, 0xBF000000,
    0x3F800000, 0x00000000, 0x00000000, 0x0200001F, 0x80000000, 0xB0670001, 0x0200001F, 0x80000000,
    0xB0670002, 0x0200001F, 0x80000000, 0xB02F0004, 0x0200001F, 0x80000000, 0xB0230000, 0x0200001F,
    0x90000000, 0xA00F0800, 0x0200001F, 0x90000000, 0xA00F0801, 0x0200001F, 0x90000000, 0xA00F0804,
    0x02000001, 0x80210000, 0xB0AA0004, 0x02000001, 0x80220000, 0xB0FF0004, 0x03000042, 0x802F0000,
    0x80E40000, 0xA0E40804, 0x03000042, 0x802F0001, 0xB0E40004, 0xA0E40804, 0x03000042, 0x802F0002,
    0xB0E40000, 0xA0E40801, 0x03000042, 0x802F0003, 0xB0E40000, 0xA0E40800, 0x03000002, 0x80280002,
    0x81000001, 0xA0550000, 0x03000002, 0x80380002, 0x81000000, 0x80FF0002, 0x03000002, 0x80070000,
    0x80E40002, 0xA0000000, 0x03000002, 0x80270000, 0x80E40000, 0x80E40000, 0x02000024, 0x80270001,
    0x80E40000, 0x02000024, 0x80270000, 0xB0E40002, 0x03000008, 0x80380001, 0x80E40001, 0x80E40000,
    0x03000008, 0x80310000, 0x80E40001, 0xB0E40001, 0x03000005, 0x802E0000, 0x80FF0001, 0xA01B0004,
    0x03000005, 0x802E0000, 0x80FF0002, 0x80E40000, 0x04000004, 0x80270000, 0xA0E40003, 0x80000000,
    0x801B0000, 0x03000002, 0x80270003, 0x80E40000, 0xA0E40001, 0x02000001, 0x802F0800, 0x80E40003,
    0x0000FFFF,
];
const NATIVE_2038: &[u32] = &[
    0xFFFF0201, 0x005BFFFE, 0x42415443, 0x0000001C, 0x00000137, 0xFFFF0201, 0x00000007, 0x0000001C,
    0x20000100, 0x00000130, 0x000000A8, 0x00010002, 0x00060001, 0x000000B8, 0x00000000, 0x000000C8,
    0x00040003, 0x00120001, 0x000000D8, 0x00000000, 0x000000E8, 0x00000003, 0x00020001, 0x000000D8,
    0x00000000, 0x000000F0, 0x00020002, 0x000A0001, 0x000000B8, 0x00000000, 0x000000FF, 0x00030003,
    0x000E0001, 0x000000D8, 0x00000000, 0x00000107, 0x00010003, 0x00060001, 0x000000D8, 0x00000000,
    0x00000111, 0x00030002, 0x000E0002, 0x00000120, 0x00000000, 0x69626D41, 0x43746E65, 0x726F6C6F,
    0xABABAB00, 0x00030001, 0x00040001, 0x00000001, 0x00000000, 0x65747441, 0x7461756E, 0x4D6E6F69,
    0xAB007061, 0x000C0004, 0x00010001, 0x00000001, 0x00000000, 0x65736142, 0x0070614D, 0x74696D45,
    0x636E6174, 0x6C6F4365, 0x4700726F, 0x4D776F6C, 0x4E007061, 0x616D726F, 0x70614D6C, 0x4C535000,
    0x74686769, 0x6F6C6F43, 0xABAB0072, 0x00030001, 0x00040001, 0x0000000A, 0x00000000, 0x325F7370,
    0x4D00625F, 0x6F726369, 0x74666F73, 0x29522820, 0x534C4820, 0x6853204C, 0x72656461, 0x6D6F4320,
    0x656C6970, 0x2E392072, 0x392E3332, 0x322E3934, 0x00383733, 0x05000051, 0xA00F0000, 0xBF000000,
    0x3F800000, 0x00000000, 0x00000000, 0x0200001F, 0x80000000, 0xB0670001, 0x0200001F, 0x80000000,
    0xB0670002, 0x0200001F, 0x80000000, 0xB02F0004, 0x0200001F, 0x80000000, 0xB0230000, 0x0200001F,
    0x90000000, 0xA00F0800, 0x0200001F, 0x90000000, 0xA00F0801, 0x0200001F, 0x90000000, 0xA00F0803,
    0x0200001F, 0x90000000, 0xA00F0804, 0x02000001, 0x80210000, 0xB0AA0004, 0x02000001, 0x80220000,
    0xB0FF0004, 0x03000042, 0x802F0000, 0x80E40000, 0xA0E40804, 0x03000042, 0x802F0001, 0xB0E40004,
    0xA0E40804, 0x03000042, 0x802F0002, 0xB0E40000, 0xA0E40801, 0x03000042, 0x800F0003, 0xB0E40000,
    0xA0E40803, 0x03000042, 0x802F0004, 0xB0E40000, 0xA0E40800, 0x03000002, 0x80280002, 0x81000001,
    0xA0550000, 0x03000002, 0x80380002, 0x81000000, 0x80FF0002, 0x03000002, 0x80070000, 0x80E40002,
    0xA0000000, 0x03000002, 0x80270000, 0x80E40000, 0x80E40000, 0x02000024, 0x80270001, 0x80E40000,
    0x02000024, 0x80270000, 0xB0E40002, 0x03000008, 0x80380001, 0x80E40001, 0x80E40000, 0x03000008,
    0x80380003, 0x80E40001, 0xB0E40001, 0x03000005, 0x80270000, 0x80FF0001, 0xA0E40004, 0x03000005,
    0x80270000, 0x80FF0002, 0x80E40000, 0x04000004, 0x80270000, 0xA0E40003, 0x80FF0003, 0x80E40000,
    0x02000001, 0x80070001, 0xA0E40002, 0x04000004, 0x80270001, 0x80E40001, 0x80E40003, 0xA0E40001,
    0x03000002, 0x80270004, 0x80E40000, 0x80E40001, 0x02000001, 0x802F0800, 0x80E40004, 0x0000FFFF,
];
// Executable tokens from installed high-quality package 019 SLS2034.
// The non-semantic CTAB comment is omitted; all shader instructions
// remain byte-for-byte native.
const NATIVE_2034: &[u32] = &[
    0xFFFF0201, 0x05000051, 0xA00F0000, 0x40000000, 0x00000000, 0x3F800000, 0x00000000, 0x05000051,
    0xA00F0006, 0xBF000000, 0x3F800000, 0x3E4CCCCD, 0x3F000000, 0x0200001F, 0x80000000, 0xB0070002,
    0x0200001F, 0x80000000, 0xB0070003, 0x0200001F, 0x80000000, 0xB0070004, 0x0200001F, 0x80000000,
    0xB0070005, 0x0200001F, 0x80000000, 0xB0070006, 0x0200001F, 0x80000000, 0xB0070007, 0x0200001F,
    0x80000000, 0xB0030000, 0x0200001F, 0x80000000, 0xB00F0001, 0x0200001F, 0x80000000, 0x90070000,
    0x0200001F, 0x80000000, 0x900F0001, 0x0200001F, 0x90000000, 0xA00F0800, 0x0200001F, 0x90000000,
    0xA00F0801, 0x03000042, 0x802F0000, 0xB0E40000, 0xA0E40800, 0x02000001, 0x80280001, 0xA0550006,
    0x03000002, 0x80010001, 0x81FF0001, 0xA0FF0001, 0x04000058, 0x80010001, 0x80000001, 0xA0550000,
    0xA0AA0000, 0x03000002, 0x80020001, 0x80FF0000, 0xA1FF001B, 0x03000005, 0x800F0002, 0x80000001,
    0x80550001, 0x01000041, 0x800F0002, 0x03000042, 0x802F0002, 0xB0E40000, 0xA0E40801, 0x03000005,
    0x80270001, 0x80E40000, 0x90E40000, 0x04000058, 0x80270000, 0xA100001B, 0x80E40000, 0x80E40001,
    0x03000005, 0x80280003, 0x80FF0000, 0xA0FF0001, 0x03000002, 0x80070001, 0xB1E40001, 0xA0E40013,
    0x02000006, 0x80080000, 0xA0FF0013, 0x03000005, 0x80270001, 0x80E40001, 0x80FF0000, 0x03000008,
    0x80320001, 0x80E40001, 0x80E40001, 0x03000002, 0x80070004, 0xB1E40001, 0xA0E40014, 0x02000006,
    0x80080000, 0xA0FF0014, 0x03000005, 0x80270004, 0x80E40004, 0x80FF0000, 0x03000008, 0x80340001,
    0x80E40004, 0x80E40004, 0x03000002, 0x80260001, 0x81E40001, 0xA0550006, 0x02000024, 0x80270004,
    0xB0E40005, 0x03000002, 0x80070002, 0x80E40002, 0xA0000006, 0x03000002, 0x80270002, 0x80E40002,
    0x80E40002, 0x02000024, 0x80270005, 0x80E40002, 0x03000008, 0x80380000, 0x80E40005, 0x80E40004,
    0x0200000F, 0x80210002, 0x80FF0000, 0x02000024, 0x80270004, 0xB0E40006, 0x03000008, 0x80380000,
    0x80E40005, 0x80E40004, 0x0200000F, 0x80220002, 0x80FF0000, 0x02000024, 0x80270004, 0xB0E40007,
    0x03000008, 0x80380000, 0x80E40005, 0x80E40004, 0x0200000F, 0x80240002, 0x80FF0000, 0x03000005,
    0x80270002, 0x80E40002, 0xA0AA001B, 0x0200000E, 0x80210004, 0x80000002, 0x0200000E, 0x80220004,
    0x80550002, 0x0200000E, 0x80240004, 0x80AA0002, 0x03000005, 0x80270002, 0x80FF0002, 0x80E40004,
    0x02000001, 0x80210001, 0xA0550006, 0x03000005, 0x80270002, 0x80E40001, 0x80E40002, 0x03000008,
    0x80220004, 0x80E40005, 0xB0E40003, 0x03000008, 0x80240004, 0x80E40005, 0xB0E40004, 0x03000008,
    0x80210004, 0x80E40005, 0xB0E40002, 0x02000001, 0x80380000, 0x80000004, 0x03000005, 0x80270006,
    0x80FF0000, 0xA0E40003, 0x03000002, 0x80370007, 0x80E40004, 0xA0FF0006, 0x03000002, 0x80070004,
    0x81E40004, 0xA0AA0006, 0x03000005, 0x80270007, 0x80E40002, 0x80E40007, 0x04000058, 0x80270002,
    0x80E40004, 0x80E40007, 0x80E40002, 0x03000005, 0x80270004, 0x80000002, 0xA0E40003, 0x04000004,
    0x80270007, 0x80550002, 0xA0E40004, 0x80E40004, 0x03000002, 0x80080000, 0x80FF0001, 0xA1FF0002,
    0x04000058, 0x80270004, 0x80FF0000, 0x80E40004, 0x80E40007, 0x04000004, 0x80270002, 0x80AA0002,
    0xA0E40005, 0x80E40004, 0x02000001, 0x80280002, 0xA0000000, 0x03000002, 0x80080002, 0x80FF0002,
    0xA1FF0002, 0x04000058, 0x80270002, 0x80FF0002, 0x80E40004, 0x80E40002, 0x03000005, 0x80270002,
    0x80E40002, 0xB0FF0001, 0x02000024, 0x80270004, 0xB0E40003, 0x03000008, 0x80380005, 0x80E40005,
    0x80E40004, 0x03000005, 0x80270004, 0x80FF0005, 0xA0E40004, 0x04000004, 0x80270004, 0x80E40004,
    0x80550001, 0x80E40006, 0x04000058, 0x80270004, 0x80FF0000, 0x80E40006, 0x80E40004, 0x02000024,
    0x80270006, 0xB0E40004, 0x03000008, 0x80380000, 0x80E40005, 0x80E40006, 0x03000005, 0x80270005,
    0x80FF0000, 0xA0E40005, 0x04000004, 0x80270001, 0x80E40005, 0x80AA0001, 0x80E40004, 0x04000058,
    0x80270001, 0x80FF0002, 0x80E40004, 0x80E40001, 0x03000002, 0x80270001, 0x80E40001, 0xA0E40001,
    0x0300000B, 0x80270004, 0x80E40001, 0xA0550000, 0x04000004, 0x80270000, 0x80E40004, 0x80E40000,
    0x80E40002, 0x04000012, 0x80270001, 0x90FF0001, 0x90E40001, 0x80E40000, 0x04000058, 0x80270003,
    0xA155001B, 0x80E40000, 0x80E40001, 0x02000001, 0x802F0800, 0x80E40003, 0x0000FFFF,
];
const NATIVE_2045: &[u32] = &[
    0xFFFF0201, 0x0037FFFE, 0x42415443, 0x0000001C, 0x000000A7, 0xFFFF0201, 0x00000003, 0x0000001C,
    0x20000100, 0x000000A0, 0x00000058, 0x00030003, 0x000E0001, 0x00000068, 0x00000000, 0x00000078,
    0x00000003, 0x00020001, 0x00000068, 0x00000000, 0x00000082, 0x00030002, 0x000E0002, 0x00000090,
    0x00000000, 0x65747441, 0x7461756E, 0x4D6E6F69, 0xAB007061, 0x000C0004, 0x00010001, 0x00000001,
    0x00000000, 0x6D726F4E, 0x614D6C61, 0x53500070, 0x6867694C, 0x6C6F4374, 0xAB00726F, 0x00030001,
    0x00040001, 0x0000000A, 0x00000000, 0x325F7370, 0x4D00625F, 0x6F726369, 0x74666F73, 0x29522820,
    0x534C4820, 0x6853204C, 0x72656461, 0x6D6F4320, 0x656C6970, 0x2E392072, 0x392E3332, 0x322E3934,
    0x00383733, 0x05000051, 0xA00F0000, 0xBF000000, 0x3F800000, 0x00000000, 0x00000000, 0x0200001F,
    0x80000000, 0xB0670001, 0x0200001F, 0x80000000, 0xB0670002, 0x0200001F, 0x80000000, 0xB02F0004,
    0x0200001F, 0x80000000, 0xB02F0005, 0x0200001F, 0x80000000, 0xB0230000, 0x0200001F, 0x90000000,
    0xA00F0800, 0x0200001F, 0x90000000, 0xA00F0803, 0x02000001, 0x80210000, 0xB0AA0005, 0x02000001,
    0x80220000, 0xB0FF0005, 0x02000001, 0x80210001, 0xB0AA0004, 0x02000001, 0x80220001, 0xB0FF0004,
    0x03000042, 0x802F0000, 0x80E40000, 0xA0E40803, 0x03000042, 0x802F0002, 0xB0E40005, 0xA0E40803,
    0x03000042, 0x802F0003, 0xB0E40000, 0xA0E40800, 0x03000042, 0x802F0001, 0x80E40001, 0xA0E40803,
    0x03000042, 0x802F0004, 0xB0E40004, 0xA0E40803, 0x03000002, 0x80280003, 0x81000002, 0xA0550000,
    0x03000002, 0x80380003, 0x81000000, 0x80FF0003, 0x03000002, 0x80070000, 0x80E40003, 0xA0000000,
    0x03000002, 0x80270000, 0x80E40000, 0x80E40000, 0x02000024, 0x80270002, 0x80E40000, 0x02000024,
    0x80270000, 0xB0E40002, 0x03000008, 0x80380002, 0x80E40002, 0x80E40000, 0x03000005, 0x80270000,
    0x80FF0002, 0xA0E40004, 0x03000005, 0x80270000, 0x80FF0003, 0x80E40000, 0x03000002, 0x80280000,
    0x81000004, 0xA0550000, 0x03000002, 0x80380000, 0x81000001, 0x80FF0000, 0x02000024, 0x80270001,
    0xB0E40001, 0x03000008, 0x80310001, 0x80E40002, 0x80E40001, 0x03000005, 0x80270001, 0x80000001,
    0xA0E40003, 0x04000004, 0x80270000, 0x80E40001, 0x80FF0000, 0x80E40000, 0x02000001, 0x80280000,
    0xA0550000, 0x02000001, 0x802F0800, 0x80E40000, 0x0000FFFF,
];
const NATIVE_2046: &[u32] = &[
    0xFFFF0201, 0x0037FFFE, 0x42415443, 0x0000001C, 0x000000A7, 0xFFFF0201, 0x00000003, 0x0000001C,
    0x20000100, 0x000000A0, 0x00000058, 0x00030003, 0x000E0001, 0x00000068, 0x00000000, 0x00000078,
    0x00000003, 0x00020001, 0x00000068, 0x00000000, 0x00000082, 0x00030002, 0x000E0003, 0x00000090,
    0x00000000, 0x65747441, 0x7461756E, 0x4D6E6F69, 0xAB007061, 0x000C0004, 0x00010001, 0x00000001,
    0x00000000, 0x6D726F4E, 0x614D6C61, 0x53500070, 0x6867694C, 0x6C6F4374, 0xAB00726F, 0x00030001,
    0x00040001, 0x0000000A, 0x00000000, 0x325F7370, 0x4D00625F, 0x6F726369, 0x74666F73, 0x29522820,
    0x534C4820, 0x6853204C, 0x72656461, 0x6D6F4320, 0x656C6970, 0x2E392072, 0x392E3332, 0x322E3934,
    0x00383733, 0x05000051, 0xA00F0000, 0xBF000000, 0x3F800000, 0x00000000, 0x00000000, 0x0200001F,
    0x80000000, 0xB0670001, 0x0200001F, 0x80000000, 0xB0670002, 0x0200001F, 0x80000000, 0xB0670003,
    0x0200001F, 0x80000000, 0xB02F0004, 0x0200001F, 0x80000000, 0xB02F0005, 0x0200001F, 0x80000000,
    0xB02F0006, 0x0200001F, 0x80000000, 0xB0230000, 0x0200001F, 0x90000000, 0xA00F0800, 0x0200001F,
    0x90000000, 0xA00F0803, 0x02000001, 0x80210000, 0xB0AA0004, 0x02000001, 0x80220000, 0xB0FF0004,
    0x02000001, 0x80210001, 0xB0AA0005, 0x02000001, 0x80220001, 0xB0FF0005, 0x02000001, 0x80210002,
    0xB0AA0006, 0x02000001, 0x80220002, 0xB0FF0006, 0x03000042, 0x802F0000, 0x80E40000, 0xA0E40803,
    0x03000042, 0x802F0003, 0xB0E40004, 0xA0E40803, 0x03000042, 0x802F0001, 0x80E40001, 0xA0E40803,
    0x03000042, 0x802F0004, 0xB0E40005, 0xA0E40803, 0x03000042, 0x802F0005, 0xB0E40000, 0xA0E40800,
    0x03000042, 0x802F0002, 0x80E40002, 0xA0E40803, 0x03000042, 0x802F0006, 0xB0E40006, 0xA0E40803,
    0x03000002, 0x80280005, 0x81000003, 0xA0550000, 0x03000002, 0x80380005, 0x81000000, 0x80FF0005,
    0x03000002, 0x80210000, 0x81000004, 0xA0550000, 0x03000002, 0x80310000, 0x81000001, 0x80000000,
    0x02000024, 0x80270001, 0xB0E40002, 0x03000002, 0x800E0000, 0x801B0005, 0xA0000000, 0x03000002,
    0x80270003, 0x801B0000, 0x801B0000, 0x02000024, 0x80270004, 0x80E40003, 0x03000008, 0x80380004,
    0x80E40004, 0x80E40001, 0x03000005, 0x802E0000, 0x80FF0004, 0xA01B0004, 0x03000005, 0x80270000,
    0x80000000, 0x801B0000, 0x02000024, 0x80270001, 0xB0E40001, 0x03000008, 0x80380000, 0x80E40004,
    0x80E40001, 0x03000005, 0x80270001, 0x80FF0000, 0xA0E40003, 0x04000004, 0x80270000, 0x80E40001,
    0x80FF0005, 0x80E40000, 0x03000002, 0x80280000, 0x81000006, 0xA0550000, 0x03000002, 0x80380000,
    0x81000002, 0x80FF0000, 0x02000024, 0x80270001, 0xB0E40003, 0x03000008, 0x80310001, 0x80E40004,
    0x80E40001, 0x03000005, 0x80270001, 0x80000001, 0xA0E40005, 0x04000004, 0x80270000, 0x80E40001,
    0x80FF0000, 0x80E40000, 0x02000001, 0x80280000, 0xA0550000, 0x02000001, 0x802F0800, 0x80E40000,
    0x0000FFFF,
];
#[repr(C)]
#[derive(Clone, Copy)]
struct PositionVertex {
    position: [f32; 3],
}

fn raster_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for object shader validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(window, TEST_SIZE, TEST_SIZE, D3DDEVTYPE_HAL)
        .or_else(|_| {
            direct3d.create_windowed_device(window, TEST_SIZE, TEST_SIZE, D3DDEVTYPE_NULLREF)
        })
        .expect("HAL or NULLREF D3D9 device")
}

fn set_point_clamp_sampler(device: &Device9Ref<'_>, stage: u32) {
    device
        .set_sampler_state(stage, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)
        .expect("clamp U");
    device
        .set_sampler_state(stage, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)
        .expect("clamp V");
    device
        .set_sampler_state(stage, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)
        .expect("point minification");
    device
        .set_sampler_state(stage, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)
        .expect("point magnification");
    device
        .set_sampler_state(stage, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)
        .expect("no mip filter");
}

fn read_pixels(device: &Device9Ref<'_>, surface: &Surface9) -> Vec<[f32; 4]> {
    let staging = device
        .create_system_memory_surface(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("object shader readback surface");
    device
        .copy_render_target_data(surface, &staging)
        .expect("object shader render-target readback");
    staging.read_rgba16f().expect("object shader HDR pixels")
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ObjectVertex {
    position: [f32; 4],
    tangent: [f32; 4],
    binormal: [f32; 4],
    normal: [f32; 4],
    uv: [f32; 4],
    color: [f32; 4],
}

struct ObjectDraw {
    owner: Device9,
    surface: Surface9,
    vertices: [ObjectVertex; 6],
    vs: [[f32; 4]; 35],
    ps: [[f32; 4]; 34],
}

impl ObjectDraw {
    fn new() -> Self {
        use libpsycho::os::windows::directx9::{
            D3DDECLTYPE_FLOAT4, D3DDECLTYPE_UNUSED, D3DDECLUSAGE_BINORMAL, D3DDECLUSAGE_COLOR,
            D3DDECLUSAGE_NORMAL, D3DDECLUSAGE_POSITION, D3DDECLUSAGE_TANGENT,
            D3DDECLUSAGE_TEXCOORD, D3DVERTEXELEMENT9,
        };

        let owner = raster_device();
        let device = owner.as_ref();
        let mut layout = [
            D3DDECLUSAGE_POSITION,
            D3DDECLUSAGE_TANGENT,
            D3DDECLUSAGE_BINORMAL,
            D3DDECLUSAGE_NORMAL,
            D3DDECLUSAGE_TEXCOORD,
            D3DDECLUSAGE_COLOR,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, usage)| D3DVERTEXELEMENT9 {
            Stream: 0,
            Offset: (index * 16) as u16,
            Type: D3DDECLTYPE_FLOAT4.0 as u8,
            Usage: usage.0 as u8,
            ..Default::default()
        })
        .collect::<Vec<_>>();
        layout.push(D3DVERTEXELEMENT9 {
            Stream: 0xFF,
            Type: D3DDECLTYPE_UNUSED.0 as u8,
            ..Default::default()
        });
        let declaration = device.create_vertex_declaration(&layout).unwrap();
        device.set_vertex_declaration(&declaration).unwrap();

        let target = device
            .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
            .unwrap();
        let surface = target.surface_level(0).unwrap();
        device.set_render_target(0, &surface).unwrap();
        device.set_depth_stencil_surface(None).unwrap();
        device.set_render_state(D3DRS_ZENABLE, 0).unwrap();
        device.set_render_state(D3DRS_ALPHABLENDENABLE, 0).unwrap();
        device
            .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
            .unwrap();
        let mut textures = Vec::new();
        for (slot, pixel) in [0xFFBCBCBC, 0xFF8080FF].into_iter().enumerate() {
            let texture = device
                .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
                .unwrap();
            texture.write_level0_argb_pixel(pixel).unwrap();
            device.set_texture(slot as u32, &texture).unwrap();
            set_point_clamp_sampler(&device, slot as u32);
            textures.push(texture);
        }

        // Valid orthonormal frames on opposite sides of a coarse rounded surface.
        // Move the projected transition by subpixels without changing the sun.
        let vertex = |x, y, facing: f32| ObjectVertex {
            position: [x, y, 0.5, 1.0],
            tangent: [0.2, 0.0, -facing, 0.0],
            binormal: [0.0, 1.0, 0.0, 0.0],
            normal: [facing, 0.0, 0.2, 0.0],
            uv: [0.5; 4],
            color: [1.0; 4],
        };
        let facing = 0.96_f32.sqrt();
        let a = vertex(-1.2, -1.0, facing);
        let b = vertex(1.2, -1.0, -facing);
        let c = vertex(-1.2, 1.0, facing);
        let d = vertex(1.2, 1.0, -facing);
        let vertices = [a, b, c, c, b, d];
        let mut vs = [[0.0; 4]; 35];
        for (index, row) in vs[..4].iter_mut().enumerate() {
            row[index] = 1.0;
        }
        vs[14] = [100.0, 1.0, 1.0, 0.0];
        vs[16] = [0.0, 100.0, 0.0, 0.0];
        vs[17][2] = 1.0;
        vs[25] = [1.0, 0.0, 0.0, 0.0]; // Sun plus zero specular fade at the handoff.
        let mut ps = [[0.0; 4]; 34];
        ps[1][3] = 1.0;
        ps[2][3] = 1.0;
        ps[3] = [1.0, 1.0, 1.0, 0.0];
        ps[27] = [1.0, 1.0, 60.0, 0.0];
        ps[32] = [0.0, 1.0, 1.0, 1.0];
        ps[33][0] = 1.0;

        Self {
            owner,
            surface,
            vertices,
            vs,
            ps,
        }
    }

    fn convex_surface() -> Self {
        let mut draw = Self::new();
        for vertex in &mut draw.vertices {
            vertex.normal[0] *= -1.0;
            vertex.tangent[2] *= -1.0;
        }
        draw
    }

    // Track the same point under perspective while the camera approaches
    // along the Z axis. The center ray and the surface frame stay aligned.
    fn approach(&mut self, pair: (u16, u16)) -> [f32; 4] {
        let (v, p) = object_pair(pair);
        let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
        self.vs[2] = [0.0, 0.0, 0.0, 1.0];
        [10.0, 5.89, 5.87, 4.0].map(|distance| {
            let eye_z = distance + self.vertices[0].position[2];
            self.vs[3] = [0.0, 0.0, -1.0, eye_z];
            self.vs[16][..3].copy_from_slice(&[0.0, 0.0, eye_z]);
            self.render(&v, &p)[1][center][0]
        })
    }

    fn render(&self, vertex: &[u32], pixel: &[u32]) -> [Vec<[f32; 4]>; 3] {
        let device = self.owner.as_ref();
        device.set_pixel_shader_constant_f(0, &self.ps).unwrap();
        let mut vs = self.vs;
        let mesh = &self.vertices;
        let vertex = device.create_vertex_shader(vertex).unwrap();
        let pixel = device.create_pixel_shader(pixel).unwrap();
        device.set_vertex_shader(&vertex).unwrap();
        device.set_pixel_shader(&pixel).unwrap();
        [-0.04, 0.0, 0.04].map(|offset| {
            vs[0][3] = offset;
            device.set_vertex_shader_constant_f(0, &vs).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
                .unwrap();
            device.begin_scene().unwrap();
            unsafe {
                device
                    .draw_primitive_up(D3DPT_TRIANGLELIST, 2, mesh)
                    .unwrap()
            };
            device.end_scene().unwrap();
            read_pixels(&device, &self.surface)
        })
    }
}

fn object_pair((v, p): (u16, u16)) -> (Vec<u32>, Vec<u32>) {
    let compile = |stage, sls, target| {
        let template = object_template_id(stage, sls).unwrap().template;
        crate::shaders::compile_hlsl_source_target(
            "object-sun-incidence",
            &object_template_source(template),
            target,
        )
        .unwrap()
    };

    (
        compile(ShaderStage::Vertex, v, "vs_3_0"),
        compile(ShaderStage::Pixel, p, "ps_3_0"),
    )
}

#[test]
fn shipped_object_sun_preserves_diffuse_without_overpowering_it_with_gloss() {
    let shipped: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../../config/omv.toml")).unwrap();
    let profile = crate::effects::pbr::NativePbrSettings::from(shipped.graphics.native_pbr)
        .object_profile
        .sanitized_values();
    let mut draw = ObjectDraw::new();
    draw.vs[16] = [0.0, 0.0, 100.0, 0.0];
    draw.vs[25] = [0.0, 0.0, 1.0, 0.0];
    let (v, p) = object_pair((2012, 2017));
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    let [before, after] = [[0.2712182, 1.619926, 1.108241, 1.0], profile].map(|settings| {
        draw.ps[32][1..].copy_from_slice(&settings[..3]);
        draw.ps[33][0] = settings[3];
        [0.0, 1.0].map(|fade| {
            draw.vs[25][3] = fade;
            draw.render(&v, &p)[1][center][0]
        })
    });
    assert!((after[0] - before[0]).abs() < 0.002);
    let gloss = after[1] - after[0];
    assert!(
        gloss > 0.0 && gloss < after[0] && after[1] < before[1],
        "{before:?} -> {after:?}"
    );
}

#[test]
fn object_sun_keeps_native_incidence_across_the_distance_handoff() {
    let draw = ObjectDraw::new();
    let native = draw.render(NATIVE_SUN_VERTEX, NATIVE_SUN_LOD_PIXEL);
    for (v, p) in [(2000, 2002), (2012, 2017), (2022, 2031), (2025, 2034)] {
        let (vertex, pixel) = object_pair((v, p));
        let output = draw.render(&vertex, &pixel);
        for (actual, expected) in output.iter().zip(&native) {
            let row_start = (TEST_SIZE * (TEST_SIZE / 2)) as usize;
            let indices = row_start + 4..row_start + TEST_SIZE as usize - 4;
            for x in indices {
                let brightness = actual[x][0];
                let native = expected[x][0];
                assert!(
                    brightness <= native + 0.012 && brightness >= native * 0.85 - 0.012,
                    "SLS {v}/{p} changed sunlight incidence at x={}: PBR={brightness}, native={native}",
                    x - row_start
                );
                assert!((actual[x][3] - expected[x][3]).abs() < 0.002);
            }
        }
    }
}

#[test]
fn object_approach_keeps_the_axial_view_on_a_rounded_surface() {
    let mut draw = ObjectDraw::convex_surface();
    draw.vs[25] = [0.0, 0.0, 1.0, 0.0];
    for pair in [(2000, 2000), (2012, 2017), (2022, 2031), (2025, 2034)] {
        let samples = draw.approach(pair);
        assert!(
            samples[0] > 0.1 && samples.iter().all(|x| (x - samples[0]).abs() <= 0.002),
            "axial approach {pair:?}: {samples:?}"
        );
    }
}

#[test]
fn object_point_lighting_stays_on_axis_across_the_distance_handoff() {
    let mut draw = ObjectDraw::convex_surface();
    draw.vs[26] = [0.0, 0.0, 4.5, 5.0];
    draw.ps[19] = draw.vs[26];
    draw.vs[17][2] = 2.0;
    draw.ps[2][3] = 2.0;
    let mut reference = None;
    for (pair, opt) in [
        ((2008, 2011), false),
        ((2016, 2023), false),
        ((2022, 2031), false),
        ((2025, 2034), false),
        ((2020, 2029), false),
        ((2023, 2032), true),
        ((2026, 2035), true),
    ] {
        draw.vs[16][3] = if opt { 1.0 } else { 0.0 };
        draw.vs[25][3] = if pair.0 == 2023 { 1.0 } else { 0.0 };
        draw.ps[3] = if opt { [1.0; 4] } else { [0.0; 4] };
        draw.ps[4] = if opt { [0.0, 0.0, 0.0, 60.0] } else { [1.0; 4] };
        let samples = draw.approach(pair);
        let baseline = *reference.get_or_insert(samples[0]);
        assert!(
            baseline > 0.1 && samples.iter().all(|x| (x - baseline).abs() <= 0.002),
            "point approach {pair:?}: {samples:?} versus {baseline}"
        );
    }
}

fn specular_draw() -> ObjectDraw {
    let mut draw = ObjectDraw::new();
    let device = draw.owner.as_ref();
    let normal = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .unwrap();
    normal.write_level0_argb_pixel(0xFF8080FF).unwrap();
    device.set_texture(0, &normal).unwrap();
    draw.vs[16] = [0.0, 0.0, 100.0, 0.0];
    draw
}

fn bind_clear_hair_layer(draw: &ObjectDraw) {
    let device = draw.owner.as_ref();
    let layer = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .unwrap();
    layer.write_level0_argb_pixel(0x00000000).unwrap();
    device.set_texture(4, &layer).unwrap();
}

#[test]
fn object_materials_preserve_color_with_engine_no_fog_constants() {
    let mut draw = ObjectDraw::new();
    draw.ps[1] = [0.2, 0.1, 0.3, 1.0];
    draw.ps[2][..3].fill(0.5);
    bind_clear_hair_layer(&draw);
    for pair in [(2000, 2000), (2012, 2017), (2012, 2019), (2025, 2034)] {
        let (v, p) = object_pair(pair);
        draw.vs[14] = [100.0, 1.0, 1.0, 0.0];
        let reference = draw.render(&v, &p);
        draw.vs[14] = [500000.0, 0.0, 0.0, 0.0];
        let actual = draw.render(&v, &p);
        let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
        assert!(reference == actual, "{pair:?} lost color with no fog");
        assert!(reference[1][center][0] > 0.01);
        draw.vs[14] = [1.0; 4];
        assert_eq!(draw.render(&v, &p)[1][center][0], 0.0, "{pair:?} full fog");
    }
}

#[test]
fn object_helpers_ignore_material_fog() {
    let mut draw = specular_draw();
    draw.vs[25] = [0.0, 0.0, 1.0, 1.0];
    for pair in [(2040, 2047), (2040, 2048)] {
        let (v, p) = object_pair(pair);
        // Native helper rows have no fog interpolator. c14 can still hold
        // either the previous material's fog or the engine's no-fog value.
        draw.vs[14] = [100.0, 1.0, 1.0, 0.0];
        let reference = draw.render(&v, &p);
        assert!(reference.iter().flatten().any(|pixel| pixel[0] > 0.01));
        for fog in [[1.0, 1.0, 1.0, 0.0], [500000.0, 0.0, 0.0, 0.0]] {
            draw.vs[14] = fog;
            assert!(
                reference == draw.render(&v, &p),
                "{pair:?} changed with {fog:?}"
            );
        }
    }
}

fn flat_hair_frame(draw: &mut ObjectDraw) {
    bind_clear_hair_layer(draw);
    for vertex in &mut draw.vertices {
        vertex.normal = [0.0, 0.0, 1.0, 0.0];
        vertex.tangent = [1.0, 0.0, 0.0, 0.0];
    }
}

#[test]
fn hair_point_highlights_fade_to_the_radius_in_every_slot() {
    let mut draw = specular_draw();
    flat_hair_frame(&mut draw);
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    for (last, pair) in [(2044, 2052), (2046, 2054), (2048, 2056)]
        .into_iter()
        .enumerate()
    {
        let (v, p) = object_pair(pair);
        for slot in 0..=last {
            draw.ps[3..6].fill([0.0; 4]);
            draw.ps[3 + slot] = [1.0, 0.5, 0.25, 0.0];
            // Same radius and normal as the separate ordinary specular case.
            // Keep the eye and light direction fixed across the boundary.
            let samples = [1.0, 2.5, 4.0, 4.999, 5.0, 5.001, 6.0].map(|distance| {
                draw.vs[25..28].fill([0.0, 0.0, 0.5 + distance, 5.0]);
                draw.render(&v, &p)[1][center][0]
            });
            assert!(
                samples.windows(2).all(|s| s[0] >= s[1])
                    && (samples[2] - 0.252).abs() < 0.002
                    && samples[3] < 0.001
                    && samples[4] == 0.0,
                "{pair:?} slot {slot}: {samples:?}"
            );
        }
    }
}

#[test]
fn hair_highlights_stay_dark_through_light_view_opposition() {
    let mut draw = specular_draw();
    flat_hair_frame(&mut draw);
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    // Pass the emitter through the grazing eye ray, well inside its radius.
    // The reflection half-vector vanishes here. Its projection cannot
    // produce a flash. Black tint isolates the combined specular term.
    draw.vs[16] = [-100.0, 0.0, 0.5, 0.0];
    let mut peak = 0.0_f32;
    for (pair, point) in [
        ((2044, 2052), true),
        ((2040, 2048), false),
        ((2012, 2019), false),
    ] {
        let (v, p) = object_pair(pair);
        let samples = [-0.001, -0.0001, 0.0, 0.0001, 0.001].map(|slope| {
            draw.vs[25] = if point {
                [4.0, 0.0, 0.5 + 4.0 * slope, 5.0]
            } else {
                [1.0, 0.0, slope, 1.0]
            };
            draw.render(&v, &p)[1][center][0]
        });
        for sample in samples {
            assert!(sample.is_finite());
            peak = peak.max(sample.abs());
        }
    }
    assert!(peak < 0.002, "peak at opposition: {peak}");
}

#[test]
fn hair_point_range_is_independent_of_the_eye() {
    let mut draw = ObjectDraw::new();
    flat_hair_frame(&mut draw);
    draw.ps[2] = [0.5; 4];
    draw.ps[32] = [0.0, 0.2712182, 1.619926, 1.108241];
    draw.ps[3] = [0.0; 4];
    draw.ps[4] = [1.0, 0.5, 0.25, 0.0];
    let (v, p) = object_pair((2008, 2013));
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    for distance in [1.0, 2.5, 4.0, 4.999, 5.0, 5.001] {
        draw.vs[26] = [distance * 0.96_f32.sqrt(), 0.0, 0.5 + distance * 0.2, 5.0];
        let [front, back] = [100.0, -100.0].map(|x| {
            draw.vs[16] = [x, 0.0, 1.5, 0.0];
            draw.render(&v, &p)[1][center]
        });
        assert_eq!(front[0] > 0.0, distance < 5.0);
        for c in 0..4 {
            assert!(
                (front[c] - back[c]).abs() < 0.002,
                "distance {distance}: {front:?} vs {back:?}"
            );
        }
    }
}

#[test]
fn object_lod_retains_diffuse_color_under_backlighting() {
    check_diffuse_backlighting(&[(2000, 2002), (2001, 2002)]);
}

#[test]
fn hair_retains_diffuse_color_under_backlighting() {
    check_diffuse_backlighting(&[(2000, 2009), (2012, 2019)]);
}

fn check_diffuse_backlighting(pairs: &[(u16, u16)]) {
    let mut draw = ObjectDraw::new();
    flat_hair_frame(&mut draw);
    draw.ps[2] = [0.5; 4];
    draw.ps[32] = [0.0, 0.2712182, 1.619926, 1.108241];
    draw.vs[25] = [0.96_f32.sqrt(), 0.0, 0.2, 0.0];
    // With neutral tint, no ambient and zero specular fade, the native hair
    // and LOD rows both return the same vertex-colored Lambert response.
    let native = draw.render(NATIVE_SUN_VERTEX, NATIVE_SUN_LOD_PIXEL);
    for &pair in pairs {
        let (v, p) = object_pair(pair);
        for x in [-100.0, 0.0, 100.0] {
            draw.vs[16] = [x, 0.0, 1.5, 0.0];
            let output = draw.render(&v, &p);
            for (actual, expected) in output.iter().flatten().zip(native.iter().flatten()) {
                for c in 0..4 {
                    assert!(
                        (actual[c] - expected[c]).abs() < 0.002,
                        "{pair:?} eye {x}: {actual:?} vs {expected:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn combined_and_separate_hair_highlights_keep_the_same_energy() {
    let mut draw = specular_draw();
    flat_hair_frame(&mut draw);
    // Zero tint isolates the combined highlight. Native SLS2019 and
    // SLS2048 both return 0.7 for aligned axes and opaque normal alpha.
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    draw.vs[25] = [0.0, 0.0, 1.0, 1.0];
    for pair in [(2012, 2019), (2040, 2048)] {
        let (v, p) = object_pair(pair);
        let value = draw.render(&v, &p)[1][center];
        assert!((value[0] - 0.7).abs() < 0.002, "{pair:?}: {value:?}");
    }
}

#[test]
fn object_hair_highlights_ignore_material_gloss() {
    let mut draw = specular_draw();
    bind_clear_hair_layer(&draw);
    draw.ps[2] = [0.5; 4];
    draw.vs[25] = [0.6, 0.0, 0.8, 1.0];
    for pair in [(2040, 2048), (2012, 2019), (2044, 2052)] {
        if pair.1 == 2052 {
            draw.vs[25] = [3.0, 0.0, 4.5, 10.0];
        }
        let (v, p) = object_pair(pair);
        draw.ps[27][2] = 1.0;
        let reference = draw.render(&v, &p);
        assert!(
            reference.iter().flatten().any(|pixel| pixel[0] > 0.001),
            "{pair:?} dark"
        );
        draw.ps[27][2] = 128.0;
        assert!(reference == draw.render(&v, &p), "{pair:?} read c27.z");
    }
}

#[test]
fn separate_point_highlights_respect_the_same_radius_as_combined_lighting() {
    let mut draw = specular_draw();
    // The plane is four units from each light. Rotate the active slot to
    // exercise every offset in the separate point-specular passes.
    for (index, pair) in [(2044, 2051), (2046, 2053), (2048, 2055)]
        .into_iter()
        .enumerate()
    {
        let (v, p) = object_pair(pair);
        for slot in 0..=index {
            draw.ps[3..6].fill([0.0; 4]);
            draw.ps[3 + slot] = [1.0, 0.5, 0.25, 0.0];
            let [outside, inside] = [3.9, 5.0].map(|radius| {
                draw.vs[25..28].fill([0.0, 0.0, 4.5, radius]);
                draw.render(&v, &p)
                    .into_iter()
                    .flatten()
                    .map(|pixel| pixel[0])
                    .fold(0.0, f32::max)
            });
            assert!(
                outside == 0.0 && inside > 0.01,
                "{pair:?} slot {slot}: {outside}, {inside}"
            );
        }
    }
}

#[test]
fn high_light_grazing_highlight_is_continuous_under_the_native_limit() {
    let mut draw = ObjectDraw::new();
    let (high_v, high_p) = object_pair((2025, 2034));
    draw.vertices = draw.vertices.map(|mut v| {
        v.normal = [0.0, 0.0, 1.0, 0.0];
        v.tangent = [1.0, 0.0, 0.0, 0.0];
        v
    });
    // The native gloss limit changes abruptly at N.L = 0.2. Keep the
    // halfway vector aligned with the sampled 0xFF8080FF normal and check
    // adjacent incidences on either side against package 019.
    draw.ps[27][2] = 128.0;
    let highlights = [0.1999_f32, 0.2001].map(|cosine| {
        let tangent = ((1.0 - cosine * cosine) * 0.5).sqrt();
        let n = cosine / 65027.0_f32.sqrt();
        draw.vs[25] = [n + tangent, n - tangent, n * 255.0, 1.0];
        draw.vs[16] = [
            1000.0 * (n - tangent),
            1000.0 * (n + tangent),
            0.5 + 255000.0 * n,
            0.0,
        ];
        let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
        let actual = draw.render(&high_v, &high_p)[1][center][0];
        let ceiling = draw.render(&high_v, NATIVE_2034)[1][center][0];
        assert!(
            actual > 0.7 && actual <= ceiling + 0.002,
            "highlight {actual}, native {ceiling}"
        );
        actual
    });
    assert!(
        (highlights[0] - highlights[1]).abs() <= 0.002,
        "grazing step {highlights:?}"
    );
}

#[test]
fn combined_specular_handoff_converges_to_the_non_specular_equation() {
    let mut draw = ObjectDraw::new();
    // The 2x pass builder can leave ADTS10 for ordinary ADT2 when the
    // specular flag drops. A point four units above this surface must have
    // zero influence everywhere at radius 3.9, even across rotating frames.
    let (high_v, high_p) = object_pair((2025, 2034));
    let ordinary = [object_pair((2008, 2011)), object_pair((2016, 2023))];
    draw.vs[17][2] = 2.0;
    draw.ps[2][3] = 2.0;
    draw.ps[3] = [0.0; 4];
    draw.ps[4] = [1.0, 0.5, 0.25, 0.0];
    for (radius, gain) in [(3.9, 1.0), (5.0, 1.0), (5.0, 1.315_789)] {
        draw.ps[32][2] = gain;
        draw.vs[26] = [0.0, 0.0, 4.5, radius];
        draw.ps[19] = draw.vs[26];
        let high = draw.render(&high_v, &high_p);
        let peak = high.iter().flatten().map(|c| c[0]).fold(0.0, f32::max);
        if radius < 4.0 {
            assert_eq!(peak, 0.0);
        } else {
            assert!(peak > 0.1);
        }
        for (v, p) in &ordinary {
            let low = draw.render(v, p);
            for (a, b) in high.iter().flatten().zip(low.iter().flatten()) {
                for channel in 0..4 {
                    assert!(
                        (a[channel] - b[channel]).abs() <= 0.002,
                        "ADTS10 to ordinary point light radius={radius} gain={gain}: {a:?} -> {b:?}"
                    );
                }
            }
        }
    }

    // Exercise the ordinary combined row from zero to full gloss. Ambient
    // must survive the handoff and only the highlight should follow c25.w.
    draw.ps[1] = [0.1, 0.2, 0.3, 1.0];
    draw.ps[32][2] = 1.0;
    draw.vs[16] = [0.0, 0.0, 100.0, 0.0];
    draw.vs[25] = [0.0, 0.0, 1.0, 0.0];
    let (v, p) = object_pair((2012, 2017));
    let (dv, dp) = object_pair((2000, 2000));
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    let ambient = draw.render(&dv, &dp)[1][center];
    draw.ps[3] = [1.0, 0.5, 0.25, 0.0];
    let base = draw.render(&dv, &dp)[1][center];
    let [off, mid, full] = [0.0, 0.5, 1.0].map(|fade| {
        draw.vs[25][3] = fade;
        draw.render(&v, &p)[1][center]
    });
    for c in 0..3 {
        assert!((ambient[c] - draw.ps[1][c] * (188.0 / 255.0)).abs() <= 0.002);
        assert!((base[c] - off[c]).abs() <= 0.002 && base[c] > ambient[c]);
        assert!(
            full[c] > off[c] && full[c] <= off[c] + 1.002,
            "{off:?} {full:?}"
        );
        assert!((mid[c] - (off[c] + full[c]) * 0.5).abs() <= 0.002);
    }
}

#[test]
fn high_light_count_gates_match_the_native_contract() {
    let mut draw = ObjectDraw::new();
    draw.vs[16] = [0.0, 0.0, 100.0, 0.0];
    draw.vs[26..31].fill([0.0, 0.0, 4.5, 5.0]);
    draw.ps[19..24].fill(draw.vs[26]);
    // Leave the next light staged at full intensity. It must contribute
    // exactly when the draw count includes its slot, including OPT slot zero.
    for (pair, opt, capacity) in [
        ((2020, 2029), false, 6),
        ((2022, 2031), false, 4),
        ((2023, 2032), true, 4),
        ((2025, 2034), false, 3),
        ((2026, 2035), true, 3),
    ] {
        let (v, p) = object_pair(pair);
        for slot in usize::from(!opt)..capacity {
            draw.ps[3..9].fill([0.0; 4]);
            draw.ps[3 + slot] = [1.0, 0.5, 0.25, 0.0];
            let [off, on] = [slot, slot + 1].map(|count| {
                if opt {
                    draw.vs[16][3] = count as f32;
                    draw.vs[25][3] = if pair.0 == 2023 { count as f32 } else { 1.0 };
                    draw.ps[3][3] = count as f32;
                    draw.ps[4][3] = 60.0;
                } else {
                    draw.vs[17][2] = count as f32;
                    draw.vs[25][3] = 1.0;
                    draw.ps[2][3] = count as f32;
                }
                draw.render(&v, &p)[1][(TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize]
            });
            assert_eq!(off, [0.0, 0.0, 0.0, 1.0], "inactive {pair:?} slot {slot}");
            assert!(
                on[0] > 0.1 && on[1] > on[2] && on[2] > 0.0,
                "active {pair:?} slot {slot}: {on:?}"
            );
        }
    }
}

#[test]
fn high_light_handoff_preserves_diffuse_at_each_light_count() {
    let mut draw = ObjectDraw::new();
    let vs = draw.vs;
    let ps = draw.ps;
    // At the endpoint, switching between the two ADTS10 rows must not change
    // direct diffuse energy, including with boosted object lighting. OPT uses
    // point lights only and moves the vertex count when c25.w holds the fade.
    for (diffuse, specular, opt) in [
        ((2022, 2031), (2025, 2034), false),
        ((2023, 2032), (2026, 2035), true),
    ] {
        let (dv, dp) = object_pair(diffuse);
        let (sv, sp) = object_pair(specular);
        for count in 1..=3 {
            let mut lit_vs = vs;
            let mut lit_ps = ps;
            if opt {
                lit_vs[16][3] = count as f32;
                lit_ps[3][3] = count as f32;
                lit_ps[4][3] = 60.0;
            } else {
                lit_vs[17][2] = count as f32;
                lit_ps[2][3] = count as f32;
            }
            for i in 0..3 {
                lit_vs[26 + i] = [1.0 - i as f32, 0.0, 2.0, 5.0];
                lit_ps[19 + i] = lit_vs[26 + i];
            }
            lit_ps[4][..3].copy_from_slice(&[0.8, 0.2, 0.4]);
            lit_ps[5][..3].copy_from_slice(&[0.4, 0.6, 0.2]);
            let mut diffuse_vs = lit_vs;
            if opt {
                diffuse_vs[25][3] = count as f32;
            }
            for gain in [1.0, 1.25, 2.0] {
                lit_ps[32][2] = gain;
                draw.ps = lit_ps;
                draw.vs = lit_vs;
                let near = draw.render(&sv, &sp);
                draw.vs = diffuse_vs;
                let far = draw.render(&dv, &dp);
                for (a, b) in near.iter().flatten().zip(far.iter().flatten()) {
                    for channel in 0..4 {
                        assert!(
                            (a[channel] - b[channel]).abs() <= 0.002,
                            "ADTS10 handoff opt={opt} count={count} gain={gain}: {a:?} -> {b:?}"
                        );
                    }
                }
            }
        }
    }
}

fn only_light_fixture_vertex_source() -> &'static [u8] {
    br#"
struct Input { float4 position : POSITION; };
struct Output {
    float4 position : POSITION;
    float4 fogColor : COLOR1;
    float2 uv : TEXCOORD0;
    float4 lightDir : TEXCOORD1;
    float4 light2Dir : TEXCOORD2;
    float4 light3Dir : TEXCOORD3;
    float4 light2Attenuation : TEXCOORD4;
    float4 light3Attenuation : TEXCOORD5;
    float3 viewDir : TEXCOORD6;
};
Output Main(Input input) {
    Output output;
    output.position = input.position;
    output.fogColor = 0.0;
    output.uv = 0.5;
    output.lightDir = float4(0.0, 0.0, 1.0, 0.0);
    output.light2Dir = float4(0.0, 0.0, 1.0, 0.0);
    output.light3Dir = 0.0;
    output.light2Attenuation = 0.5;
    output.light3Attenuation = 0.5;
    output.viewDir = float3(0.0, 0.0, 1.0);
    return output;
}
"#
}

fn render_only_light_pixel_shader(
    device: &Device9Ref<'_>,
    native: bool,
    self_illuminated: bool,
) -> (Vec<[f32; 4]>, Vec<[f32; 4]>) {
    let vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "only_light_behavior.vs",
        only_light_fixture_vertex_source(),
        "vs_3_0",
    )
    .expect("only-light fixture vertex shader");
    let sls = if self_illuminated { 2038 } else { 2037 };
    let pixel_bytecode = if native {
        if self_illuminated {
            NATIVE_2038.to_vec()
        } else {
            NATIVE_2037.to_vec()
        }
    } else {
        let template = object_template_id(ShaderStage::Pixel, sls)
            .expect("only-light object pixel template")
            .template;
        crate::shaders::compile_hlsl_source_target(
            "pbr_only_light_behavior.ps",
            object_template_source(template).as_ref(),
            "ps_3_0",
        )
        .expect("shipped PBR only-light pixel shader")
    };
    let vertex_shader = device
        .create_vertex_shader(&vertex_bytecode)
        .expect("only-light fixture vertex object");
    let pixel_shader = device
        .create_pixel_shader(&pixel_bytecode)
        .expect("only-light pixel object");

    let base = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("only-light base texture");
    base.write_level0_argb_pixel(0xFF08_0410)
        .expect("only-light base texel");
    let normal = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("only-light normal texture");
    normal
        .write_level0_argb_pixel(0xFF80_80FF)
        .expect("only-light normal texel");
    let glow = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("only-light glow texture");
    glow.write_level0_argb_pixel(0xFF40_4020)
        .expect("only-light glow texel");
    let attenuation = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("only-light attenuation texture");
    attenuation
        .write_level0_argb_pixel(0xFF00_0000)
        .expect("only-light attenuation texel");
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("only-light HDR target");
    let surface = output.surface_level(0).expect("only-light HDR surface");

    device
        .set_render_target(0, &surface)
        .expect("only-light HDR binding");
    device
        .set_depth_stencil_surface(None)
        .expect("no only-light depth surface");
    device
        .set_viewport(&D3DVIEWPORT9 {
            X: 0,
            Y: 0,
            Width: TEST_SIZE,
            Height: TEST_SIZE,
            MinZ: 0.0,
            MaxZ: 1.0,
        })
        .expect("only-light viewport");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .expect("clear only-light target");
    device.set_fvf(D3DFVF_XYZ).expect("only-light position FVF");
    device
        .set_vertex_shader(&vertex_shader)
        .expect("only-light fixture vertex shader");
    device
        .set_pixel_shader(&pixel_shader)
        .expect("only-light pixel shader");
    device
        .set_texture(0, &base)
        .expect("only-light base sampler");
    device
        .set_texture(1, &normal)
        .expect("only-light normal sampler");
    device
        .set_texture(3, &glow)
        .expect("only-light glow sampler");
    device
        .set_texture(4, &attenuation)
        .expect("only-light attenuation sampler");
    for stage in [0, 1, 3, 4] {
        set_point_clamp_sampler(device, stage);
    }
    device
        .set_render_state(D3DRS_ZENABLE, 0)
        .expect("disable only-light depth test");
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 0)
        .expect("disable only-light depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable only-light blending");
    device
        .set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
        .expect("enable only-light color writes");
    device
        .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
        .expect("disable only-light culling");

    let mut constants = [[0.0f32; 4]; 34];
    constants[1] = [0.02, 0.015, 0.01, 1.0];
    constants[2] = [0.15, 0.08, 0.04, 1.0];
    constants[3] = [0.42, 0.18, 0.08, 0.0];
    constants[4] = [0.36, 0.15, 0.06, 0.0];
    constants[32] = [0.0, 0.751_681_4, 1.315_789, 0.865_497_1];
    constants[33] = [1.0, 0.0, 0.0, 0.0];
    device
        .set_pixel_shader_constant_f(0, &constants)
        .expect("only-light pixel constants");

    let triangle = [
        PositionVertex {
            position: [-1.0, -1.0, 0.5],
        },
        PositionVertex {
            position: [3.0, -1.0, 0.5],
        },
        PositionVertex {
            position: [-1.0, 3.0, 0.5],
        },
    ];
    device
        .begin_scene()
        .expect("begin only-light behavior draw");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle)
            .expect("only-light behavior draw");
    }
    device.end_scene().expect("end only-light behavior draw");
    let object_pixels = read_pixels(device, &surface);
    let bloom_pixels = render_bloom_extract(device, &output);
    (object_pixels, bloom_pixels)
}

fn diffuse_point_fixture_vertex_source() -> &'static [u8] {
    br#"
float4 FixtureLight : register(c0);
float4 FixtureView : register(c1);

struct Input { float4 position : POSITION; };
struct Output {
    float4 position : POSITION;
    float4 fogColor : COLOR1;
    float2 uv : TEXCOORD0;
    float4 lightDir : TEXCOORD1;
    float4 light2Dir : TEXCOORD2;
    float4 light3Dir : TEXCOORD3;
    float4 lightAttenuation : TEXCOORD4;
    float4 light2Attenuation : TEXCOORD5;
    float4 light3Attenuation : TEXCOORD6;
    float3 viewDir : TEXCOORD7;
};

Output Main(Input input) {
    Output output;
    float3 view = normalize(FixtureView.xyz);
    output.position = input.position;
    output.fogColor = 0.0;
    output.uv = 0.5;
    output.lightDir = FixtureLight;
    output.light2Dir = FixtureLight;
    output.light3Dir = FixtureLight;
    output.lightAttenuation = 0.5;
    output.light2Attenuation = 0.5;
    output.light3Attenuation = 0.5;
    output.viewDir = view;
    return output;
}
"#
}

fn high_light_fixture_vertex_source() -> &'static [u8] {
    br#"
float4 FixtureLight : register(c0);
float4 FixtureView : register(c1);
float4 NativeLayout : register(c2);

struct Input { float4 position : POSITION; };
struct Output {
    float4 position : POSITION;
    float4 vertexColor : COLOR0;
    float4 fogColor : COLOR1;
    float2 uv : TEXCOORD0;
    float4 localPosition : TEXCOORD1;
    float4 lightDir : TEXCOORD2;
    float4 light2Dir : TEXCOORD3;
    float4 light3Dir : TEXCOORD4;
    float4 halfway : TEXCOORD5;
    float4 halfway2 : TEXCOORD6;
    float4 halfway3 : TEXCOORD7;
};

Output Main(Input input) {
    Output output;
    float3 light = normalize(FixtureLight.xyz);
    // Match the native high-row contract: view is normalized per vertex and
    // its halfway vectors are then interpolated independently of the packed
    // view components consumed by OMV's per-pixel PBR response.
    float3 localPosition = float3(input.position.xy, 0.0);
    float3 view = normalize(FixtureView.xyz * FixtureView.w - localPosition);
    output.position = input.position;
    output.vertexColor = 1.0;
    output.fogColor = 0.0;
    output.uv = 0.5;
    output.localPosition = float4(0.0, 0.0, 0.0, FixtureLight.w);
    output.lightDir = float4(light, view.x);
    // Native uses two more light directions. OMV uses these lanes and
    // the unused halfway components for the surface's identity frame.
    output.light2Dir = float4(NativeLayout.x ? light : float3(1, 0, 0), view.y);
    output.light3Dir = float4(NativeLayout.x ? light : float3(0, 1, 0), view.z);
    output.halfway = float4(normalize(light + view), 0);
    output.halfway2 = output.halfway;
    output.halfway3 = float4(output.halfway.xyz, 1);
    return output;
}
"#
}

fn append_fence_bar(vertices: &mut Vec<PositionVertex>, rising: bool, offset: f32) {
    let x0 = -1.6;
    let x1 = 1.6;
    let half_width = 0.025;
    let slope = if rising { 1.0 } else { -1.0 };
    let p0 = PositionVertex {
        position: [x0, slope * x0 + offset - half_width, 0.2],
    };
    let p1 = PositionVertex {
        position: [x1, slope * x1 + offset - half_width, 0.2],
    };
    let p2 = PositionVertex {
        position: [x1, slope * x1 + offset + half_width, 0.2],
    };
    let p3 = PositionVertex {
        position: [x0, slope * x0 + offset + half_width, 0.2],
    };
    vertices.extend_from_slice(&[p0, p1, p2, p0, p2, p3]);
}

fn render_diffuse_point_fence_scene(
    device: &Device9Ref<'_>,
    native: bool,
    light_count: u32,
    camera_angle_degrees: f32,
) -> (Vec<[f32; 4]>, Vec<[f32; 4]>) {
    let fixture_vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "diffuse_point_fence_behavior.vs",
        diffuse_point_fixture_vertex_source(),
        "vs_3_0",
    )
    .expect("only-specular fence fixture vertex shader");
    let solid_vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "object_fence_depth.vs",
        br#"
struct Input { float4 position : POSITION; };
float4 Main(Input input) : POSITION { return input.position; }
"#,
        "vs_3_0",
    )
    .expect("fence depth vertex shader");
    let solid_pixel_bytecode = crate::shaders::compile_hlsl_source_target(
        "object_fence_depth.ps",
        br#"float4 Main() : COLOR0 { return float4(0.035, 0.035, 0.035, 1.0); }"#,
        "ps_3_0",
    )
    .expect("fence depth pixel shader");
    let sls = match light_count {
        2 => 2045,
        3 => 2046,
        _ => panic!("unsupported diffuse-point light count"),
    };
    let pixel_bytecode = if native {
        if light_count == 2 {
            NATIVE_2045.to_vec()
        } else {
            NATIVE_2046.to_vec()
        }
    } else {
        let template = object_template_id(ShaderStage::Pixel, sls)
            .expect("diffuse-point object pixel template")
            .template;
        crate::shaders::compile_hlsl_source_target(
            "pbr_diffuse_point_fence_behavior.ps",
            object_template_source(template).as_ref(),
            "ps_3_0",
        )
        .expect("shipped PBR two-light diffuse-point pixel shader")
    };
    let fixture_vertex_shader = device
        .create_vertex_shader(&fixture_vertex_bytecode)
        .expect("diffuse-point fixture vertex object");
    let solid_vertex_shader = device
        .create_vertex_shader(&solid_vertex_bytecode)
        .expect("fence depth vertex object");
    let solid_pixel_shader = device
        .create_pixel_shader(&solid_pixel_bytecode)
        .expect("fence depth pixel object");
    let pixel_shader = device
        .create_pixel_shader(&pixel_bytecode)
        .expect("diffuse-point pixel object");

    let normal = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("diffuse-point normal texture");
    normal
        .write_level0_argb_pixel(0xFF80_80FF)
        .expect("diffuse-point normal texel");
    let attenuation = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("diffuse-point attenuation texture");
    attenuation
        .write_level0_argb_pixel(0xFF00_0000)
        .expect("diffuse-point attenuation texel");
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("only-specular fence HDR target");
    let surface = output
        .surface_level(0)
        .expect("only-specular fence HDR surface");
    let depth = device
        .create_depth_stencil_surface(
            TEST_SIZE,
            TEST_SIZE,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_NONE,
            0,
            true,
        )
        .expect("only-specular fence depth surface");

    device
        .set_render_target(0, &surface)
        .expect("only-specular fence HDR binding");
    device
        .set_depth_stencil_surface(Some(&depth))
        .expect("only-specular fence depth binding");
    device
        .set_viewport(&D3DVIEWPORT9 {
            X: 0,
            Y: 0,
            Width: TEST_SIZE,
            Height: TEST_SIZE,
            MinZ: 0.0,
            MaxZ: 1.0,
        })
        .expect("only-specular fence viewport");
    device
        .clear_attachments(
            D3DCLEAR_TARGET as u32 | D3DCLEAR_ZBUFFER as u32,
            0xFF10_1010,
            1.0,
            0,
        )
        .expect("clear only-specular fence scene");
    device
        .set_fvf(D3DFVF_XYZ)
        .expect("only-specular fence position FVF");
    device
        .set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
        .expect("enable only-specular fence color writes");
    device
        .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
        .expect("disable only-specular fence culling");
    device
        .set_render_state(D3DRS_ZENABLE, 1)
        .expect("enable only-specular fence depth test");
    device
        .set_render_state(D3DRS_ZFUNC, D3DCMP_LESSEQUAL.0 as u32)
        .expect("only-specular fence depth function");

    let mut fence = Vec::with_capacity(36);
    for offset in [-1.0, 0.0, 1.0] {
        append_fence_bar(&mut fence, true, offset);
        append_fence_bar(&mut fence, false, offset);
    }

    device
        .begin_scene()
        .expect("begin only-specular fence scene");
    device
        .set_vertex_shader(&solid_vertex_shader)
        .expect("fence depth vertex shader");
    device
        .set_pixel_shader(&solid_pixel_shader)
        .expect("fence depth pixel shader");
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 1)
        .expect("enable fence depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable fence blending");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, (fence.len() / 3) as u32, &fence)
            .expect("fence depth draw");
    }

    device
        .set_vertex_shader(&fixture_vertex_shader)
        .expect("only-specular fixture vertex shader");
    device
        .set_pixel_shader(&pixel_shader)
        .expect("only-specular pixel shader");
    device
        .set_texture(0, &normal)
        .expect("diffuse-point normal sampler");
    device
        .set_texture(3, &attenuation)
        .expect("diffuse-point attenuation sampler");
    for stage in [0, 3] {
        set_point_clamp_sampler(device, stage);
    }
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 0)
        .expect("disable only-specular depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 1)
        .expect("enable native additive blending");
    device
        .set_render_state(D3DRS_SRCBLEND, D3DBLEND_ONE.0 as u32)
        .expect("only-specular source blend");
    device
        .set_render_state(D3DRS_DESTBLEND, D3DBLEND_ONE.0 as u32)
        .expect("only-specular destination blend");

    let radians = camera_angle_degrees.to_radians();
    let light = [radians.sin(), 0.0, radians.cos(), 1.0];
    let view = [-radians.sin(), 0.0, radians.cos(), 0.0];
    device
        .set_vertex_shader_constant_f(0, &[light, view])
        .expect("only-specular camera/light fixture constants");
    let mut constants = [[0.0f32; 4]; 34];
    constants[3] = [0.4, 0.4, 0.4, 0.0];
    constants[4] = [0.4, 0.4, 0.4, 0.0];
    constants[5] = [0.4, 0.4, 0.4, 0.0];
    constants[27] = [0.0, 0.0, 60.0, 0.0];
    constants[32] = [0.0, 0.751_681_4, 1.315_789, 0.865_497_1];
    constants[33] = [1.0, 0.0, 0.0, 0.0];
    device
        .set_pixel_shader_constant_f(0, &constants)
        .expect("only-specular pixel constants");

    let wearable = [
        PositionVertex {
            position: [-1.0, -1.0, 0.7],
        },
        PositionVertex {
            position: [3.0, -1.0, 0.7],
        },
        PositionVertex {
            position: [-1.0, 3.0, 0.7],
        },
    ];
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &wearable)
            .expect("only-specular wearable draw");
    }
    device.end_scene().expect("end only-specular fence scene");
    let scene_pixels = read_pixels(device, &surface);
    let bloom_pixels = render_bloom_extract(device, &output);
    (scene_pixels, bloom_pixels)
}

fn render_high_light_fence_scene(
    device: &Device9Ref<'_>,
    native: bool,
    camera_angle_degrees: f32,
    camera_distance: f32,
    specular_fade: f32,
) -> (Vec<[f32; 4]>, Vec<[f32; 4]>) {
    let fixture_vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "high_light_fence_behavior.vs",
        high_light_fixture_vertex_source(),
        "vs_3_0",
    )
    .expect("high-light fence fixture vertex shader");
    let solid_vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "object_only_specular_fence_depth.vs",
        br#"
struct Input { float4 position : POSITION; };
float4 Main(Input input) : POSITION { return input.position; }
"#,
        "vs_3_0",
    )
    .expect("only-specular fence depth vertex shader");
    let solid_pixel_bytecode = crate::shaders::compile_hlsl_source_target(
        "object_only_specular_fence_depth.ps",
        br#"float4 Main() : COLOR0 { return float4(0.035, 0.035, 0.035, 1.0); }"#,
        "ps_3_0",
    )
    .expect("only-specular fence depth pixel shader");
    let pixel_bytecode = if native {
        NATIVE_2034.to_vec()
    } else {
        let template = object_template_id(ShaderStage::Pixel, 2034)
            .expect("three-light specular object pixel template")
            .template;
        crate::shaders::compile_hlsl_source_target(
            "pbr_high_light_fence_behavior.ps",
            object_template_source(template).as_ref(),
            "ps_3_0",
        )
        .expect("shipped PBR high-light pixel shader")
    };
    let fixture_vertex_shader = device
        .create_vertex_shader(&fixture_vertex_bytecode)
        .expect("only-specular fixture vertex object");
    let solid_vertex_shader = device
        .create_vertex_shader(&solid_vertex_bytecode)
        .expect("only-specular fence depth vertex object");
    let solid_pixel_shader = device
        .create_pixel_shader(&solid_pixel_bytecode)
        .expect("only-specular fence depth pixel object");
    let pixel_shader = device
        .create_pixel_shader(&pixel_bytecode)
        .expect("only-specular pixel object");

    let base = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("high-light base texture");
    base.write_level0_argb_pixel(0xFFB0_8040)
        .expect("high-light base texel");
    let normal = device
        .create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("high-light normal texture");
    normal
        .write_level0_argb_pixel(0xFF80_80FF)
        .expect("high-light normal texel");
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("only-specular fence HDR target");
    let surface = output
        .surface_level(0)
        .expect("only-specular fence HDR surface");
    let depth = device
        .create_depth_stencil_surface(
            TEST_SIZE,
            TEST_SIZE,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_NONE,
            0,
            true,
        )
        .expect("only-specular fence depth surface");

    device
        .set_render_target(0, &surface)
        .expect("only-specular fence HDR binding");
    device
        .set_depth_stencil_surface(Some(&depth))
        .expect("only-specular fence depth binding");
    device
        .set_viewport(&D3DVIEWPORT9 {
            X: 0,
            Y: 0,
            Width: TEST_SIZE,
            Height: TEST_SIZE,
            MinZ: 0.0,
            MaxZ: 1.0,
        })
        .expect("only-specular fence viewport");
    device
        .clear_attachments(
            D3DCLEAR_TARGET as u32 | D3DCLEAR_ZBUFFER as u32,
            0xFF10_1010,
            1.0,
            0,
        )
        .expect("clear only-specular fence scene");
    device.set_fvf(D3DFVF_XYZ).expect("only-specular fence FVF");
    device
        .set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
        .expect("enable only-specular fence color writes");
    device
        .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
        .expect("disable only-specular fence culling");
    device
        .set_render_state(D3DRS_ZENABLE, 1)
        .expect("enable only-specular fence depth test");
    device
        .set_render_state(D3DRS_ZFUNC, D3DCMP_LESSEQUAL.0 as u32)
        .expect("only-specular fence depth function");

    let mut fence = Vec::with_capacity(36);
    for offset in [-1.0, 0.0, 1.0] {
        append_fence_bar(&mut fence, true, offset);
        append_fence_bar(&mut fence, false, offset);
    }
    let wearable = [
        PositionVertex {
            position: [-1.0, -1.0, 0.7],
        },
        PositionVertex {
            position: [3.0, -1.0, 0.7],
        },
        PositionVertex {
            position: [-1.0, 3.0, 0.7],
        },
    ];

    device
        .begin_scene()
        .expect("begin only-specular fence scene");
    device
        .set_vertex_shader(&solid_vertex_shader)
        .expect("only-specular fence depth vertex shader");
    device
        .set_pixel_shader(&solid_pixel_shader)
        .expect("only-specular fence depth pixel shader");
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 1)
        .expect("enable only-specular fence depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable only-specular fence blending");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, (fence.len() / 3) as u32, &fence)
            .expect("only-specular fence depth draw");
    }

    device
        .set_vertex_shader(&fixture_vertex_shader)
        .expect("only-specular fixture vertex shader");
    device
        .set_pixel_shader(&pixel_shader)
        .expect("high-light pixel shader");
    device
        .set_texture(0, &base)
        .expect("high-light base sampler");
    device
        .set_texture(1, &normal)
        .expect("high-light normal sampler");
    for stage in [0, 1] {
        set_point_clamp_sampler(device, stage);
    }
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 0)
        .expect("disable only-specular depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable high-light blending");

    let radians = camera_angle_degrees.to_radians();
    let light = [radians.sin(), 0.0, radians.cos(), specular_fade];
    let view = [-radians.sin(), 0.0, radians.cos(), camera_distance];
    device
        .set_vertex_shader_constant_f(0, &[light, view, [f32::from(native); 4]])
        .expect("only-specular camera/light fixture constants");
    let mut constants = [[0.0f32; 4]; 34];
    constants[1] = [0.04, 0.04, 0.04, 1.0];
    constants[2] = [0.0, 0.0, 0.0, 3.0];
    constants[3] = [0.75, 0.55, 0.35, 0.0];
    constants[4] = [0.65, 0.42, 0.24, 0.0];
    constants[5] = [0.55, 0.34, 0.18, 0.0];
    constants[19] = [0.0, 0.0, 1.0, 1.0];
    constants[20] = [0.0, 0.0, 1.0, 1.0];
    constants[27] = [0.0, 0.0, 60.0, 0.0];
    constants[32] = [0.0, 0.751_681_4, 1.315_789, 0.865_497_1];
    constants[33] = [1.0, 0.0, 0.0, 0.0];
    device
        .set_pixel_shader_constant_f(0, &constants)
        .expect("high-light pixel constants");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &wearable)
            .expect("high-light wearable draw");
    }
    device.end_scene().expect("end only-specular fence scene");
    let scene_pixels = read_pixels(device, &surface);
    let bloom_pixels = render_bloom_extract(device, &output);
    (scene_pixels, bloom_pixels)
}

fn render_bloom_extract(
    device: &Device9Ref<'_>,
    scene: &libpsycho::os::windows::directx9::Texture9,
) -> Vec<[f32; 4]> {
    let vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "object_neon_bloom_extract.vs",
        br#"
struct Input { float4 position : POSITION; };
struct Output { float4 position : POSITION; float2 uv : TEXCOORD0; };
Output Main(Input input) {
    Output output;
    output.position = input.position;
    output.uv = float2(input.position.x * 0.5 + 0.5, 0.5 - input.position.y * 0.5);
    return output;
}
"#,
        "vs_3_0",
    )
    .expect("bloom-extract fixture vertex shader");
    let pixel_bytecode = crate::shaders::compile_hlsl_source_target(
        "bloom_hdr_extract.hlsl",
        crate::effects::blooming_hdr::EXTRACT_SHADER,
        "ps_3_0",
    )
    .expect("shipped bloom-extract pixel shader");
    let vertex_shader = device
        .create_vertex_shader(&vertex_bytecode)
        .expect("bloom-extract vertex object");
    let pixel_shader = device
        .create_pixel_shader(&pixel_bytecode)
        .expect("bloom-extract pixel object");
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("bloom-extract HDR target");
    let surface = output.surface_level(0).expect("bloom-extract HDR surface");

    device
        .set_render_target(0, &surface)
        .expect("bloom-extract target binding");
    device
        .set_depth_stencil_surface(None)
        .expect("detach bloom-extract depth surface");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .expect("clear bloom-extract target");
    device
        .set_vertex_shader(&vertex_shader)
        .expect("bloom-extract vertex shader");
    device
        .set_pixel_shader(&pixel_shader)
        .expect("bloom-extract pixel shader");
    device.set_texture(0, scene).expect("bloom scene sampler");
    set_point_clamp_sampler(device, 0);
    device
        .set_render_state(D3DRS_ZENABLE, 0)
        .expect("disable bloom-extract depth test");
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 0)
        .expect("disable bloom-extract depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable bloom-extract blending");

    let mut constants = [[0.0f32; 4]; 6];
    constants[0] = [
        TEST_SIZE as f32,
        TEST_SIZE as f32,
        1.0 / TEST_SIZE as f32,
        1.0 / TEST_SIZE as f32,
    ];
    constants[3] = [0.34, 0.62, 0.0, 0.28];
    device
        .set_pixel_shader_constant_f(0, &constants)
        .expect("bloom-extract constants");

    let triangle = [
        PositionVertex {
            position: [-1.0, -1.0, 0.5],
        },
        PositionVertex {
            position: [3.0, -1.0, 0.5],
        },
        PositionVertex {
            position: [-1.0, 3.0, 0.5],
        },
    ];
    device.begin_scene().expect("begin bloom-extract draw");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle)
            .expect("bloom-extract draw");
    }
    device.end_scene().expect("end bloom-extract draw");
    read_pixels(device, &surface)
}

#[test]
fn megaton_only_light_rows_match_native_hdr_and_bloom_energy() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR object targets");

    for self_illuminated in [false, true] {
        let (native, native_bloom) =
            render_only_light_pixel_shader(&device, true, self_illuminated);
        let (pbr, pbr_bloom) = render_only_light_pixel_shader(&device, false, self_illuminated);
        for (index, (native, pbr)) in native.iter().zip(&pbr).enumerate() {
            for component in 0..3 {
                assert!(
                    (pbr[component] - native[component]).abs() <= 0.01,
                    "only-light row changed native HDR energy (SI={self_illuminated}, pixel {index}, component {component}): native={native:?}, pbr={pbr:?}, native_bloom={:?}, pbr_bloom={:?}",
                    native_bloom[index],
                    pbr_bloom[index],
                );
            }
        }
        for (index, (native, pbr)) in native_bloom.iter().zip(&pbr_bloom).enumerate() {
            for component in 0..3 {
                assert!(
                    (pbr[component] - native[component]).abs() <= 0.01,
                    "only-light row changed shipped bloom energy (SI={self_illuminated}, pixel {index}, component {component}): native={native:?}, pbr={pbr:?}"
                );
            }
        }
    }
}

#[test]
fn megaton_diffuse_point_rows_do_not_neon_bloom_through_fence() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR object targets");

    let mut worst_hdr_error = 0.0f32;
    let mut worst_fence_bloom_error = 0.0f32;
    let mut worst_angle = 0.0f32;
    let mut worst_light_count = 0u32;
    let mut occluded_samples = 0usize;
    for light_count in [2u32, 3] {
        for angle in [0.0f32, 35.0, 55.0, 68.0, 78.0] {
            let (native_scene, native_bloom) =
                render_diffuse_point_fence_scene(&device, true, light_count, angle);
            let (pbr_scene, pbr_bloom) =
                render_diffuse_point_fence_scene(&device, false, light_count, angle);

            for index in 0..native_scene.len() {
                let hdr_error = (pbr_scene[index][0] - native_scene[index][0]).abs();
                if hdr_error > worst_hdr_error {
                    worst_hdr_error = hdr_error;
                    worst_angle = angle;
                    worst_light_count = light_count;
                }

                // The depth-writing fence is the only region which
                // stays below this scene value. Bloom at these pixels
                // is light leaking spatially from the visible wearable
                // in its gaps.
                if native_scene[index][0] < 0.1 {
                    occluded_samples += 1;
                    let native_luma = native_bloom[index][0] * 0.2126
                        + native_bloom[index][1] * 0.7152
                        + native_bloom[index][2] * 0.0722;
                    let pbr_luma = pbr_bloom[index][0] * 0.2126
                        + pbr_bloom[index][1] * 0.7152
                        + pbr_bloom[index][2] * 0.0722;
                    worst_fence_bloom_error =
                        worst_fence_bloom_error.max((pbr_luma - native_luma).abs());
                }
            }
        }
    }

    assert!(occluded_samples > 0, "fence did not occlude the wearable");
    assert!(
        worst_hdr_error <= 0.02 && worst_fence_bloom_error <= 0.02,
        "DIFFUSE helper diverged from native additive energy during the camera sweep: HDR error={worst_hdr_error:.4} with {worst_light_count} lights at {worst_angle:.1} degrees, bloom error over depth-occluding fence={worst_fence_bloom_error:.4}"
    );
}

#[test]
fn megaton_high_light_wearable_does_not_neon_bloom_through_fence() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR object targets");

    let mut worst_hdr_excess = 0.0f32;
    let mut worst_fence_bloom_excess = 0.0f32;
    let mut worst_angle = 0.0f32;
    let mut worst_distance = 0.0f32;
    let mut worst_fade = 0.0f32;
    let mut occluded_samples = 0usize;
    for fade in [0.0f32, 0.2, 0.65, 1.0] {
        for distance in [0.75f32, 1.5, 4.0, 12.0] {
            for angle in [0.0f32, 25.0, 45.0, 60.0, 72.0, 80.0] {
                let (native_scene, native_bloom) =
                    render_high_light_fence_scene(&device, true, angle, distance, fade);
                let (pbr_scene, pbr_bloom) =
                    render_high_light_fence_scene(&device, false, angle, distance, fade);

                for index in 0..native_scene.len() {
                    for component in 0..3 {
                        let excess = pbr_scene[index][component] - native_scene[index][component];
                        if excess > worst_hdr_excess {
                            worst_hdr_excess = excess;
                            worst_angle = angle;
                            worst_distance = distance;
                            worst_fade = fade;
                        }
                    }
                    if native_scene[index][0] < 0.1 {
                        occluded_samples += 1;
                        let native_luma = native_bloom[index][0] * 0.2126
                            + native_bloom[index][1] * 0.7152
                            + native_bloom[index][2] * 0.0722;
                        let pbr_luma = pbr_bloom[index][0] * 0.2126
                            + pbr_bloom[index][1] * 0.7152
                            + pbr_bloom[index][2] * 0.0722;
                        worst_fence_bloom_excess =
                            worst_fence_bloom_excess.max(pbr_luma - native_luma);
                    }
                }
            }
        }
    }

    assert!(occluded_samples > 0, "fence did not occlude the wearable");
    assert!(
        worst_hdr_excess <= 0.02 && worst_fence_bloom_excess <= 0.02,
        "high-light wearable exceeded native HDR energy during the camera sweep: HDR excess={worst_hdr_excess:.4} at fade {worst_fade:.2}, distance {worst_distance:.2}, angle {worst_angle:.1} degrees, bloom excess over depth-occluding fence={worst_fence_bloom_excess:.4}"
    );
}
