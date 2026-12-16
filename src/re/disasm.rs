//! تفكيك وتجميع تعليمات ARM64 عبر `yaxpeax-arm` و `keystone-engine`.

use yaxpeax_arch::Decoder;
use yaxpeax_arm::armv8::a64::InstDecoder;

/// تعليمة مفككة واحدة.
#[derive(Debug, Clone)]
pub struct DisassembledInsn {
    /// عنوان PC الذي افترضناه للبداية.
    pub pc: u64,
    /// التمثيل النصي للتعليمة.
    pub text: String,
    /// البايتات الخام (4 بايت لـ A64).
    pub bytes: [u8; 4],
}

/// تفكيك سلسلة من بايتات ARM64 (little-endian) بدءاً من `base`.
/// يتوقف عند أول تعليمة غير صالحة أو عند `max_insns`.
pub fn disasm_arm64(code: &[u8], base: u64, max_insns: usize) -> Vec<DisassembledInsn> {
    let decoder = InstDecoder::default();
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut pc = base;

    while offset + 4 <= code.len() && out.len() < max_insns {
        let mut chunk = [0u8; 4];
        chunk.copy_from_slice(&code[offset..offset + 4]);

        // yaxpeax يتوقع Reader — نستخدم U8Reader على البايتات
        let mut reader = yaxpeax_arch::U8Reader::new(&chunk);
        match decoder.decode(&mut reader) {
            Ok(insn) => {
                out.push(DisassembledInsn {
                    pc,
                    text: insn.to_string(),
                    bytes: chunk,
                });
            }
            Err(_) => break,
        }
        offset += 4;
        pc = pc.wrapping_add(4);
    }
    out
}

/// تجميع كود ARM64 إلى بايتات عبر Keystone.
/// يتطلب ميزة `asm`.
#[cfg(feature = "asm")]
pub fn asm_arm64(text: &str) -> Result<Vec<u8>, String> {
    let ks = keystone_engine::Keystone::new(keystone_engine::Arch::ARM64, keystone_engine::Mode::ARM)
        .map_err(|e| format!("keystone init: {e}"))?;
    let (bytes, _stmts) = ks
        .asm(text, 0)
        .map_err(|e| format!("keystone asm error: {e}"))?;
    Ok(bytes)
}

/// مساعدة: تفكيك word واحد (u32 little-endian).
pub fn disasm_one(word: u32, pc: u64) -> Option<DisassembledInsn> {
    let bytes = word.to_le_bytes();
    let mut reader = yaxpeax_arch::U8Reader::new(&bytes);
    let decoder = InstDecoder::default();
    decoder.decode(&mut reader).ok().map(|insn| DisassembledInsn {
        pc,
        text: insn.to_string(),
        bytes,
    })
}
