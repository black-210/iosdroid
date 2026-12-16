//! نواة محاكاة iOS (ARM64) على Android بدون روت باستخدام `unicorn-engine`.
//!
//! `re` هو إطار العمل الرئيسي للهندسة العكسية.
//! الوحدات القديمة (`cpu`, `memory`, `mmio`) محفوظة كما هي خلف ميزة `legacy`:
//! ```sh
//! cargo build --features legacy
//! ```

#[cfg(feature = "legacy")]
pub mod cpu;
#[cfg(feature = "legacy")]
pub mod memory;
#[cfg(feature = "legacy")]
pub mod mmio;

pub mod re;

///   —  `use iosdroid::prelude::*;`.
pub mod prelude {
    pub use crate::re::algo;
    pub use crate::re::binary::{BinaryFormat, BinaryInfo, SectionInfo};
    pub use crate::re::cipher::{
        DecryptCandidate, aes128_ecb_decrypt, decrypt_attempts, decrypt_file_auto, rc4,
        tea_decrypt, xor, xor_brute_multi, xor_brute_single, xor_known_plaintext,
    };
    pub use crate::re::decompile::{
        BasicBlock, CryptoMarker, FullLift, LiftMode, PartialLift, lift_full, lift_partial,
        partial_summary,
    };
    pub use crate::re::disasm::{DisassembledInsn, disasm_arm64, disasm_one};
    #[cfg(feature = "asm")]
    pub use crate::re::disasm::asm_arm64;
    pub use crate::re::firmware::FirmwareImage;
    pub use crate::re::Framework;
    pub use crate::re::hwsec::{
        analyze_hardware_security, analyze_power_trace, apply_bit_flip, demo_timing_attack,
        detect_periodicity, FaultKind, FaultSchedule, generate_fault_schedule, hamming_distance,
        hamming_weight, power_sample, power_trace, RsaWeakness, scan_rsa_weakness, TimingResult,
        top_power_samples,
    };
    pub use crate::re::mmio::{
        Gpio, MmioAccess, MmioBus, MmioDevice, MmioError, MmioRegion, RawDevice, RegKind, Timer,
        Uart16550,
    };
    pub use crate::re::report::Report;
    pub use crate::re::scan::{
        StringHit, entropy, find_pattern, find_regex, scan_ascii, scan_strings, scan_utf16le,
    };
    pub use crate::re::arch::{
        ExceptionLevel, Register, SysReg, exception_vectors, feature_table, general_registers,
        pstate_flags, resolve_vector, sysreg_lookup, sysreg_name_from_asm, sysreg_table,
    };
    pub use crate::re::physvuln::{
        all_attack_vectors, assess_hardware, plan_attack, quick_assess, AttackStep,
        AttackVector, HardwareAssessment, Vulnerability,
    };
    pub use crate::re::shellcode::{find_rop_gadgets, scan_shellcode, Gadget, ShellcodeHit};
    pub use crate::re::sidechannel::{
        cpa_attack_aes_sbox_byte, cpa_selftest, fault_inject, glitch_scan, FaultModel,
        PowerModel, SecureBootState, simulate_trace,
    };
}
