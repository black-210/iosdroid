//! الثغرات الفيزيائية ومخطط الهجمات — نمذجة هجمات على العتاد:
//! fault injection, glitch, side-channel, debug exposure, secure boot bypass.
//!
//!   - `scan_hardware` —   fuse/boot/debug state   .
//!   - `plan_attack`   —   attack tree   .
//!   - `attack_vectors` —   vectors لكل هدف.

use crate::re::sidechannel::SecureBootState;

/// متجه هجوم فيزيائي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackVector {
    /// Voltage glitch —  VDD   .
    VoltageGlitch,
    /// Clock glitch —  clock   .
    ClockGlitch,
    /// Electromagnetic fault injection (EMFI).
    EmFaultInjection,
    /// Laser fault injection.
    LaserFault,
    /// Power analysis (DPA/CPA).
    PowerAnalysis,
    /// Electromagnetic analysis (EMA).
    EmAnalysis,
    /// Timing attack.
    TimingAttack,
    /// Debug port (JTAG/SWD) exploitation.
    DebugPort,
    /// Secure boot bypass via fault.
    SecureBootBypass,
    /// Rowhammer / voltage fault on memory.
    Rowhammer,
    /// Cold boot attack.
    ColdBoot,
}

impl AttackVector {
    pub fn name(self) -> &'static str {
        match self {
            AttackVector::VoltageGlitch => "voltage-glitch",
            AttackVector::ClockGlitch => "clock-glitch",
            AttackVector::EmFaultInjection => "em-fault-injection",
            AttackVector::LaserFault => "laser-fault",
            AttackVector::PowerAnalysis => "power-analysis",
            AttackVector::EmAnalysis => "em-analysis",
            AttackVector::TimingAttack => "timing-attack",
            AttackVector::DebugPort => "debug-port",
            AttackVector::SecureBootBypass => "secure-boot-bypass",
            AttackVector::Rowhammer => "rowhammer",
            AttackVector::ColdBoot => "cold-boot",
        }
    }

    pub fn difficulty(self) -> u8 {
        // 1=   , 10=  
        match self {
            AttackVector::TimingAttack => 2,
            AttackVector::PowerAnalysis => 3,
            AttackVector::EmAnalysis => 4,
            AttackVector::VoltageGlitch => 5,
            AttackVector::ClockGlitch => 5,
            AttackVector::DebugPort => 4,
            AttackVector::SecureBootBypass => 6,
            AttackVector::EmFaultInjection => 7,
            AttackVector::Rowhammer => 6,
            AttackVector::ColdBoot => 5,
            AttackVector::LaserFault => 9,
        }
    }

    pub fn cost_usd(self) -> u32 {
        match self {
            AttackVector::TimingAttack => 0,
            AttackVector::PowerAnalysis => 500,
            AttackVector::EmAnalysis => 2000,
            AttackVector::VoltageGlitch => 300,
            AttackVector::ClockGlitch => 300,
            AttackVector::DebugPort => 100,
            AttackVector::SecureBootBypass => 500,
            AttackVector::EmFaultInjection => 5000,
            AttackVector::Rowhammer => 1000,
            AttackVector::ColdBoot => 50,
            AttackVector::LaserFault => 100000,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            AttackVector::VoltageGlitch => "   VDD   instruction —   secure boot check",
            AttackVector::ClockGlitch => "   clock   —   pipeline   ",
            AttackVector::EmFaultInjection => "   EM pulse   register —   bit flip",
            AttackVector::LaserFault => "   laser   —   precise   flip",
            AttackVector::PowerAnalysis => "   power trace   key —   CPA/DPA",
            AttackVector::EmAnalysis => "   EM emanation   key —   field probe",
            AttackVector::TimingAttack => "   timing   secret —   comparison   ",
            AttackVector::DebugPort => "   JTAG/SWD    —   halt   registers",
            AttackVector::SecureBootBypass => "   fault   signature check —   unsigned code",
            AttackVector::Rowhammer => "   DRAM row hammer —   privilege escalation",
            AttackVector::ColdBoot => "   RAM   key —   cold boot",
        }
    }
}

/// نتيجة فحص العتاد —   vulnerabilities.
#[derive(Debug, Clone)]
pub struct HardwareAssessment {
    pub target_name: String,
    pub vulnerabilities: Vec<Vulnerability>,
    pub attack_vectors: Vec<AttackVector>,
    pub risk_score: u8, // 0-100
}

/// ثغرة فيزيائية.
#[derive(Debug, Clone)]
pub struct Vulnerability {
    pub vector: AttackVector,
    pub severity: u8, // 1-10
    pub description: String,
    pub mitigation: String,
}

///   SecureBootState   +   hardware config   .
pub fn assess_hardware(
    target_name: &str,
    secure_boot: &SecureBootState,
    has_voltage_glitch_protection: bool,
    has_clock_glitch_protection: bool,
    has_em_shielding: bool,
    _has_debug_lock_fuse: bool,
) -> HardwareAssessment {
    let mut vulns = Vec::new();
    let mut vectors = Vec::new();

    // 1) Secure boot checks
    if !secure_boot.secure_boot_enabled {
        vulns.push(Vulnerability {
            vector: AttackVector::SecureBootBypass,
            severity: 9,
            description: "secure boot disabled —   unsigned code".into(),
            mitigation: "enable secure boot + OTP fuse".into(),
        });
        vectors.push(AttackVector::SecureBootBypass);
    } else if !secure_boot.signature_valid {
        vulns.push(Vulnerability {
            vector: AttackVector::SecureBootBypass,
            severity: 8,
            description: "signature validation not enforced".into(),
            mitigation: "enforce signature check in ROM".into(),
        });
        vectors.push(AttackVector::SecureBootBypass);
    }

    // 2) Debug ports
    if !secure_boot.debug_lock || secure_boot.jtag_enabled || secure_boot.swd_enabled {
        vulns.push(Vulnerability {
            vector: AttackVector::DebugPort,
            severity: if secure_boot.debug_lock { 7 } else { 9 },
            description: "debug ports accessible —   halt   registers/memory".into(),
            mitigation: "lock debug via OTP fuse + disable JTAG/SWD in production".into(),
        });
        vectors.push(AttackVector::DebugPort);
    }

    // 3) Glitch protection
    if !has_voltage_glitch_protection {
        vulns.push(Vulnerability {
            vector: AttackVector::VoltageGlitch,
            severity: 7,
            description: "no voltage glitch detection —   VDD   " .into(),
            mitigation: "add voltage/clock monitors + glitch detectors".into(),
        });
        vectors.push(AttackVector::VoltageGlitch);
    }
    if !has_clock_glitch_protection {
        vulns.push(Vulnerability {
            vector: AttackVector::ClockGlitch,
            severity: 6,
            description: "no clock glitch protection".into(),
            mitigation: "clock monitor + PLL lock detection".into(),
        });
        vectors.push(AttackVector::ClockGlitch);
    }

    // 4) EM shielding
    if !has_em_shielding {
        vulns.push(Vulnerability {
            vector: AttackVector::EmAnalysis,
            severity: 5,
            description: "no EM shielding —   emanations   " .into(),
            mitigation: "EM shielding + constant-time crypto".into(),
        });
        vectors.push(AttackVector::EmAnalysis);
        vectors.push(AttackVector::EmFaultInjection);
    }

    // 5) Side-channel (always possible on HW crypto)
    vectors.push(AttackVector::PowerAnalysis);
    vectors.push(AttackVector::TimingAttack);
    vulns.push(Vulnerability {
        vector: AttackVector::PowerAnalysis,
        severity: 4,
        description: "power analysis always possible on hardware crypto".into(),
        mitigation: "masking, shuffling, constant-time implementation".into(),
    });

    //   risk score
    let risk = vulns.iter().map(|v| v.severity as u32).sum::<u32>().min(100) as u8;

    HardwareAssessment {
        target_name: target_name.to_string(),
        vulnerabilities: vulns,
        attack_vectors: vectors,
        risk_score: risk,
    }
}

///   attack plan —   priority   .
#[derive(Debug, Clone)]
pub struct AttackStep {
    pub vector: AttackVector,
    pub step_number: usize,
    pub description: String,
    pub tools_needed: Vec<&'static str>,
    pub estimated_time: &'static str,
    pub success_probability: f32,
}

///   attack plan —   priority (  difficulty  cost).
pub fn plan_attack(assessment: &HardwareAssessment) -> Vec<AttackStep> {
    let mut steps: Vec<AttackStep> = assessment
        .attack_vectors
        .iter()
        .map(|&v| {
            let (tools, time, prob) = match v {
                AttackVector::TimingAttack => (vec!["oscilloscope", "script"], "minutes", 0.9),
                AttackVector::PowerAnalysis => (vec!["oscilloscope", "probe", "CPA software"], "hours", 0.8),
                AttackVector::EmAnalysis => (vec!["EM probe", "near-field antenna"], "hours", 0.6),
                AttackVector::VoltageGlitch => (vec!["glitcher", "power supply control"], "hours", 0.7),
                AttackVector::ClockGlitch => (vec!["clock glitcher", "frequency generator"], "hours", 0.7),
                AttackVector::DebugPort => (vec!["JTAG/SWD adapter", "OpenOCD"], "minutes", 0.95),
                AttackVector::SecureBootBypass => (vec!["glitcher", "firmware analysis"], "days", 0.5),
                AttackVector::EmFaultInjection => (vec!["EM pulse generator", "positioning stage"], "days", 0.4),
                AttackVector::Rowhammer => (vec!["DRAM access", "rowhammer PoC"], "hours", 0.5),
                AttackVector::ColdBoot => (vec!["cooling spray", "RAM reader"], "minutes", 0.85),
                AttackVector::LaserFault => (vec!["laser system", "decap equipment", "precision stage"], "weeks", 0.3),
            };
            AttackStep {
                vector: v,
                step_number: 0,
                description: v.description().to_string(),
                tools_needed: tools,
                estimated_time: time,
                success_probability: prob,
            }
        })
        .collect();

    //   :   difficulty   cost   success_probability
    steps.sort_by(|a, b| {
        let da = a.vector.difficulty() as f32 / a.success_probability;
        let db = b.vector.difficulty() as f32 / b.success_probability;
        da.partial_cmp(&db).unwrap()
    });

    //   step numbers
    for (i, s) in steps.iter_mut().enumerate() {
        s.step_number = i + 1;
    }

    steps
}

///   —   target   hardware config   .
pub fn quick_assess(target_name: &str) -> HardwareAssessment {
    //   —   secure boot    ,   debug open
    let sb = SecureBootState {
        secure_boot_enabled: true,
        debug_lock: false, //   !
        rollback_counter: 0,
        min_rollback_version: 0,
        signature_valid: true,
        jtag_enabled: true, //   !
        swd_enabled: true,  //   !
    };
    assess_hardware(target_name, &sb, false, false, false, false)
}

///   —   attack vectors   target   .
pub fn all_attack_vectors() -> Vec<AttackVector> {
    vec![
        AttackVector::TimingAttack,
        AttackVector::PowerAnalysis,
        AttackVector::EmAnalysis,
        AttackVector::VoltageGlitch,
        AttackVector::ClockGlitch,
        AttackVector::DebugPort,
        AttackVector::SecureBootBypass,
        AttackVector::EmFaultInjection,
        AttackVector::Rowhammer,
        AttackVector::ColdBoot,
        AttackVector::LaserFault,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_vectors_have_difficulty() {
        for v in all_attack_vectors() {
            assert!(v.difficulty() >= 1 && v.difficulty() <= 10);
            assert!(v.cost_usd() < 200000);
        }
    }

    #[test]
    fn vulnerable_device_has_vectors() {
        let a = quick_assess("test-device");
        assert!(!a.attack_vectors.is_empty());
        assert!(a.risk_score > 0);
    }

    #[test]
    fn attack_plan_sorted() {
        let a = quick_assess("test");
        let plan = plan_attack(&a);
        assert!(!plan.is_empty());
        //   step numbers
        for (i, s) in plan.iter().enumerate() {
            assert_eq!(s.step_number, i + 1);
        }
    }
}
