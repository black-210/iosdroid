//! خريطة المعالج ARM64 — سجلات، مستويات استثناء، system registers،
//! فيكتورات، ومميزات —  مرجع حي أثناء الهندسة العكسية.
//!
//!   `register_name`, `exception_level`, `sysreg_lookup`,
//!   `feature_flags`, `vector_table`.

/// مستوى الاستثناء — ARMv8 يعرّف EL0..EL3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExceptionLevel {
    El0,
    El1,
    El2,
    El3,
}

impl ExceptionLevel {
    pub fn number(self) -> u8 {
        match self {
            ExceptionLevel::El0 => 0,
            ExceptionLevel::El1 => 1,
            ExceptionLevel::El2 => 2,
            ExceptionLevel::El3 => 3,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ExceptionLevel::El0 => "EL0 (User)",
            ExceptionLevel::El1 => "EL1 (OS Kernel)",
            ExceptionLevel::El2 => "EL2 (Hypervisor)",
            ExceptionLevel::El3 => "EL3 (Secure Monitor)",
        }
    }
}

/// سجل ARM64.
#[derive(Debug, Clone)]
pub struct Register {
    pub encoding: u8,
    pub name: &'static str,
    pub role: &'static str,
}

/// خريطة سجلات ARM64 العامة (X0–X30 + SP + PC + NZCV).
pub fn general_registers() -> Vec<Register> {
    let mut regs = Vec::new();
    for i in 0..31 {
        let (name, role) = match i {
            0 => ("X0", "argument/return value 0"),
            1 => ("X1", "argument/return value 1"),
            8 => ("X8", "indirect result / syscall number"),
            9 => ("X9", "context / platform reg"),
            16 => ("X16", "IP0 intra-procedure scratch"),
            17 => ("X17", "IP1 intra-procedure scratch"),
            18 => ("X18", "platform register"),
            19..=28 => ("callee-saved", "callee-saved general"),
            29 => ("X29", "frame pointer"),
            30 => ("X30", "link register (LR)"),
            _ => ("Xn", "general purpose"),
        };
        regs.push(Register { encoding: i as u8, name: if name.len() == 1 { Box::leak(format!("X{}", i).into_boxed_str()) } else { name }, role });
    }
    regs.push(Register { encoding: 31, name: "SP", role: "stack pointer (EL-dependent)" });
    regs.push(Register { encoding: 32, name: "PC", role: "program counter" });
    regs.push(Register { encoding: 33, name: "NZCV", role: "condition flags" });
    regs
}

/// System register — اسم + وظيفة.
#[derive(Debug, Clone)]
pub struct SysReg {
    pub name: &'static str,
    pub encoding: &'static str,
    pub role: &'static str,
    pub min_el: ExceptionLevel,
}

/// جدول system registers المهمة في ARMv8-A.
pub fn sysreg_table() -> Vec<SysReg> {
    vec![
        SysReg { name: "SCTLR_EL1", encoding: "S3_0_C1_C0_0", role: "system control: MMU, caches, alignment", min_el: ExceptionLevel::El1 },
        SysReg { name: "SCTLR_EL2", encoding: "S3_4_C1_C0_0", role: "EL2 system control (HCR-like)", min_el: ExceptionLevel::El2 },
        SysReg { name: "SCTLR_EL3", encoding: "S3_6_C1_C0_0", role: "EL3 secure monitor control", min_el: ExceptionLevel::El3 },
        SysReg { name: "TCR_EL1", encoding: "S3_0_C2_C0_2", role: "translation control: T0SZ, granule, shareability", min_el: ExceptionLevel::El1 },
        SysReg { name: "TTBR0_EL1", encoding: "S3_0_C2_C0_0", role: "translation table base 0 (low VAs)", min_el: ExceptionLevel::El1 },
        SysReg { name: "TTBR1_EL1", encoding: "S3_0_C2_C0_1", role: "translation table base 1 (high VAs)", min_el: ExceptionLevel::El1 },
        SysReg { name: "VBAR_EL1", encoding: "S3_0_C12_C0_0", role: "vector base address — exception handlers", min_el: ExceptionLevel::El1 },
        SysReg { name: "VBAR_EL2", encoding: "S3_4_C12_C0_0", role: "EL2 vector base", min_el: ExceptionLevel::El2 },
        SysReg { name: "VBAR_EL3", encoding: "S3_6_C12_C0_0", role: "EL3 vector base (secure boot!)", min_el: ExceptionLevel::El3 },
        SysReg { name: "ESR_EL1", encoding: "S3_0_C5_C2_0", role: "exception syndrome register", min_el: ExceptionLevel::El1 },
        SysReg { name: "ELR_EL1", encoding: "S3_0_C4_C0_1", role: "exception link register (return PC)", min_el: ExceptionLevel::El1 },
        SysReg { name: "SPSR_EL1", encoding: "S3_0_C4_C0_0", role: "saved PSTATE on exception", min_el: ExceptionLevel::El1 },
        SysReg { name: "CNTFRQ_EL0", encoding: "S3_3_C14_C0_0", role: "counter frequency", min_el: ExceptionLevel::El0 },
        SysReg { name: "CNTPCT_EL0", encoding: "S3_3_C14_C0_1", role: "physical count register", min_el: ExceptionLevel::El0 },
        SysReg { name: "CNTVCT_EL0", encoding: "S3_3_C14_C0_2", role: "virtual count register", min_el: ExceptionLevel::El0 },
        SysReg { name: "MAIR_EL1", encoding: "S3_0_C10_C2_0", role: "memory attribute indirection", min_el: ExceptionLevel::El1 },
        SysReg { name: "PAR_EL1", encoding: "S3_0_C7_C4_0", role: "physical address from VA (AT)", min_el: ExceptionLevel::El1 },
        SysReg { name: "ACTLR_EL1", encoding: "S3_0_C1_C0_1", role: "auxiliary control: PMU, cache", min_el: ExceptionLevel::El1 },
        SysReg { name: "CPACR_EL1", encoding: "S3_0_C1_C0_2", role: "coprocessor access control (FP/SIMD!)", min_el: ExceptionLevel::El1 },
        SysReg { name: "MIDR_EL1", encoding: "S3_0_C0_C0_0", role: "main ID: implementer, part number", min_el: ExceptionLevel::El1 },
        SysReg { name: "MPIDR_EL1", encoding: "S3_0_C0_C0_5", role: "multiprocessor affinity", min_el: ExceptionLevel::El1 },
        SysReg { name: "HCR_EL2", encoding: "S3_4_C1_C1_0", role: "hypervisor control: trap routing, VMID", min_el: ExceptionLevel::El2 },
        SysReg { name: "SCR_EL3", encoding: "S3_6_C1_C1_0", role: "secure config: NS bit routing", min_el: ExceptionLevel::El3 },
        SysReg { name: "SDER32_EL3", encoding: "S3_6_C1_C3_1", role: "secure debug enable — physical attack surface", min_el: ExceptionLevel::El3 },
    ]
}

/// ابحث عن sysreg بالاسم أو الترميز.
pub fn sysreg_lookup(query: &str) -> Vec<SysReg> {
    sysreg_table()
        .into_iter()
        .filter(|r| r.name.eq_ignore_ascii_case(query) || r.encoding.eq_ignore_ascii_case(query))
        .collect()
}

/// اسم السجل من ترميز MRS/MSR —   `mrs x0, sctlr_el1`   "SCTLR_EL1".
pub fn sysreg_name_from_asm(op: &str) -> Option<String> {
    //   :  "mrs x0, sctlr_el1"  "msr spsr_el1, x0"
    let parts: Vec<&str> = op.split(',').collect();
    if parts.len() < 2 {
        return None;
    }
    let raw = parts[1].trim().to_lowercase();
    //   "s3_0_c1_c0_0"   op0_op1_crn_crm_op2
    if raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && raw.contains('_') {
        //   — نرجع الترميز كما هو
        return Some(raw.to_uppercase());
    }
    sysreg_table()
        .iter()
        .find(|r| r.name.to_lowercase() == raw)
        .map(|r| r.name.to_string())
}

/// فيكتورات الاستثناء —  VBAR + offset.
pub fn exception_vectors() -> Vec<(u16, &'static str, &'static str)> {
    vec![
        (0x000, "SP0 sync", "synchronous exception from lower EL, SP_EL0"),
        (0x080, "SP0 IRQ", "IRQ from lower EL, SP_EL0"),
        (0x100, "SP0 FIQ", "FIQ from lower EL, SP_EL0"),
        (0x180, "SP0 SError", "SError from lower EL, SP_EL0"),
        (0x200, "SPx sync", "synchronous exception, SP_ELx"),
        (0x280, "SPx IRQ", "IRQ, SP_ELx"),
        (0x300, "SPx FIQ", "FIQ, SP_ELx"),
        (0x380, "SPx SError", "SError, SP_ELx"),
        (0x400, "lower64 sync", "synchronous exception from AArch64 lower EL"),
        (0x480, "lower64 IRQ", "IRQ from AArch64 lower EL"),
        (0x500, "lower64 FIQ", "FIQ from AArch64 lower EL"),
        (0x580, "lower64 SError", "SError from AArch64 lower EL"),
        (0x600, "lower32 sync", "synchronous exception from AArch32"),
        (0x680, "lower32 IRQ", "IRQ from AArch32"),
        (0x700, "lower32 FIQ", "FIQ from AArch32"),
        (0x780, "lower32 SError", "SError from AArch32"),
    ]
}

/// ميزات ARMv8 — مفيدة عند تحليل firmware.
pub fn feature_table() -> Vec<(&'static str, &'static str)> {
    vec![
        ("AES", "hardware AES instructions (AESE/AESD/AESMC)"),
        ("SHA1", "SHA-1 instructions"),
        ("SHA256", "SHA-256 instructions"),
        ("CRC32", "CRC32 instructions"),
        ("PMULL", "carry-less multiply (polynomial)"),
        ("LSE", "large system extensions (atomics)"),
        ("FP", "floating point"),
        ("ASIMD", "NEON/SIMD vector"),
        ("VHE", "virtualization host extensions"),
        ("SVE", "scalable vector extension"),
        ("BTI", "branch target identification (PAC-related)"),
        ("PAC", "pointer authentication — security feature"),
        ("MTE", "memory tagging extension"),
    ]
}

/// خريطة PSTATE flags.
pub fn pstate_flags() -> Vec<(&'static str, &'static str)> {
    vec![
        ("N", "neg flag (add/sub)"),
        ("Z", "zero flag"),
        ("C", "carry flag"),
        ("V", "overflow flag"),
        ("D", "debug mask"),
        ("A", "SError async mask"),
        ("I", "IRQ mask"),
        ("F", "FIQ mask"),
        ("M[3:0]", "exception level + SP sel"),
        ("SSBS", "speculative store bypass disable"),
        ("TCO", "tag check override"),
    ]
}

///  —  exception vector   عنوان + نوع.
pub fn resolve_vector(vbar: u64, offset: u16) -> u64 {
    vbar.wrapping_add(offset as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysreg_lookup_works() {
        let r = sysreg_lookup("SCTLR_EL1");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].min_el, ExceptionLevel::El1);
    }

    #[test]
    fn registers_count() {
        let regs = general_registers();
        assert_eq!(regs.len(), 34); // 31 X + SP + PC + NZCV
    }

    #[test]
    fn vector_resolution() {
        assert_eq!(resolve_vector(0x80000, 0x200), 0x80200);
    }

    #[test]
    fn exception_levels_ordered() {
        assert!(ExceptionLevel::El3 > ExceptionLevel::El0);
        assert_eq!(ExceptionLevel::El2.number(), 2);
    }
}
