//! هجمات القنوات الجانبية الفيزيائية — CPA/DPA, fault injection,
//! glitch modeling, secure-boot/fuse analysis, debug-port exposure.
//!
//!   - CPA (Correlation Power Analysis) على أول جولة AES S-box.
//!   - محاكاة power traces من Hamming Weight / Hamming Distance.
//!   - Fault injection: bit-flip / stuck-at / byte-set / glitch window.
//!   - Secure boot chain + rollback counter + debug lock modeling.

use crate::re::cipher::aes_sbox;

// ============================================================
// Power models
// ============================================================

/// نموذج استهلاك الطاقة — يُستخدم في توليد/تحليل الـ traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerModel {
    /// Hamming Weight —  1 bits.
    HammingWeight,
    /// Hamming Distance —  bit flips   previous.
    HammingDistance { prev: u8 },
    ///   MSB.
    TransitionCount,
}

impl PowerModel {
    pub fn value(&self, data: u8) -> f64 {
        match *self {
            PowerModel::HammingWeight => data.count_ones() as f64,
            PowerModel::HammingDistance { prev } => (data ^ prev).count_ones() as f64,
            PowerModel::TransitionCount => {
                //   : 0→1 و 1→0    transitions
                (data.count_ones() as f64) * 0.5 + (data.count_ones() as f64) * 0.5
            }
        }
    }
}

// ============================================================
// Power trace simulation + CPA attack
// ============================================================

///   power trace: samples   + noise.
pub fn simulate_trace(
    intermediates: &[u8],
    model: PowerModel,
    noise_std: f64,
    samples_per_op: usize,
) -> Vec<f64> {
    //   LCG   noise  (    rand).
    let mut seed = 0x12345678u64;
    let mut rand = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((seed >> 33) as f64 / (u32::MAX as f64)) - 0.5
    };

    let mut trace = Vec::with_capacity(intermediates.len() * samples_per_op);
    for &v in intermediates {
        let base = model.value(v);
        for _ in 0..samples_per_op {
            trace.push(base + rand() * noise_std);
        }
    }
    trace
}

/// Pearson correlation.
pub fn pearson(x: &[f64], y: &[f64]) -> f64 {
    let n = x.len().min(y.len()) as f64;
    if n < 2.0 {
        return 0.0;
    }
    let x = &x[..n as usize];
    let y = &y[..n as usize];
    let mx = x.iter().sum::<f64>() / n;
    let my = y.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut dx = 0.0;
    let mut dy = 0.0;
    for i in 0..x.len() {
        let a = x[i] - mx;
        let b = y[i] - my;
        num += a * b;
        dx += a * a;
        dy += b * b;
    }
    if dx == 0.0 || dy == 0.0 {
        0.0
    } else {
        num / (dx.sqrt() * dy.sqrt())
    }
}

/// CPA attack على أول byte  AES S-box.
///
///   - `traces`: Vec   trace (   intermediate) لكل plaintext.
///   - `plaintexts`:  plaintext byte  لكل trace.
///   - يُرجع (best_key_byte, correlation).
pub fn cpa_attack_aes_sbox_byte(
    traces: &[Vec<f64>],
    plaintext_bytes: &[u8],
) -> (u8, f64) {
    let sbox = aes_sbox();
    let n = traces.len().min(plaintext_bytes.len());
    if n < 10 {
        return (0, 0.0);
    }

    //   power model: HW(sbox[p ^ k])
    let mut best_key = 0u8;
    let mut best_corr = -1.0f64;

    for k in 0u8..=255 {
        let hypothesis: Vec<f64> = plaintext_bytes[..n]
            .iter()
            .map(|&p| (sbox[(p ^ k) as usize].count_ones()) as f64)
            .collect();

        //   trace   (max |corr|  sample).
        let mut max_corr = 0.0f64;
        let n_samples = traces[0].len();
        for sample in 0..n_samples {
            let col: Vec<f64> = traces.iter().map(|t| t[sample]).collect();
            let c = pearson(&col, &hypothesis).abs();
            if c > max_corr {
                max_corr = c;
            }
        }
        if max_corr > best_corr {
            best_corr = max_corr;
            best_key = k;
        }
    }
    (best_key, best_corr)
}

///   CPA self-test:   AES key byte   power traces   key.
///   (key_byte, recovered, correlation).
pub fn cpa_selftest() -> (u8, u8, f64) {
    let true_key = 0x2Au8;
    let n_traces = 300;
    let mut plaintexts = Vec::with_capacity(n_traces);
    let mut traces = Vec::with_capacity(n_traces);
    let mut seed = 0xDEADBEEFu64;
    let sbox = aes_sbox();

    for _ in 0..n_traces {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let p = (seed >> 32) as u8;
        let intermediate = sbox[(p ^ true_key) as usize];
        plaintexts.push(p);
        //   : 1 sample/op + noise
        let mut rng = seed;
        let mut noise = Vec::with_capacity(1);
        for _ in 0..1 {
            rng = rng.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
            noise.push(((rng >> 33) as f64 / u32::MAX as f64 - 0.5) * 0.8);
        }
        traces.push(vec![intermediate.count_ones() as f64 + noise[0]]);
    }

    let (recovered, corr) = cpa_attack_aes_sbox_byte(&traces, &plaintexts);
    (true_key, recovered, corr)
}

// ============================================================
// Fault injection
// ============================================================

/// نموذج حقن الأخطاء —   fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultModel {
    /// قلب bit واحد.
    BitFlip { bit: u8 },
    /// تثبيت bit.
    StuckAt { bit: u8, value: bool },
    ///  byte.
    ByteSet { value: u8 },
    ///   (glitch):      window.
    GlitchWindow { offset: usize, width: usize },
    ///   byte   0x00/0xFF.
    ByteCorrupt,
}

impl FaultModel {
    /// تطبيق الـ fault على byte.
    pub fn apply(&self, b: u8) -> u8 {
        match *self {
            FaultModel::BitFlip { bit } => b ^ (1 << (bit & 7)),
            FaultModel::StuckAt { bit, value } => {
                let mask = 1u8 << (bit & 7);
                if value { b | mask } else { b & !mask }
            }
            FaultModel::ByteSet { value } => value,
            FaultModel::GlitchWindow { .. } => b, //   caller
            FaultModel::ByteCorrupt => {
                //   0x00 أو 0xFF (    bit).
                if b.count_ones() > 4 { 0x00 } else { 0xFF }
            }
        }
    }
}

/// حمله fault injection على buffer —  كل fault في offset.
///   (offset, fault, corrupted_data).
pub fn fault_inject(data: &[u8], model: FaultModel) -> Vec<(usize, Vec<u8>)> {
    let mut results = Vec::new();
    for i in 0..data.len() {
        let mut copy = data.to_vec();
        copy[i] = model.apply(copy[i]);
        results.push((i, copy));
    }
    results
}

/// Glitch scan —   window   offsets.
///   (offset, window_data).
pub fn glitch_scan(data: &[u8], width: usize) -> Vec<(usize, Vec<u8>)> {
    let mut results = Vec::new();
    if width == 0 || width > data.len() {
        return results;
    }
    for offset in 0..=(data.len() - width) {
        let mut copy = data.to_vec();
        for b in &mut copy[offset..offset + width] {
            *b ^= 0xFF; // glitch   bit-flip
        }
        results.push((offset, copy));
    }
    results
}

///   secure boot:   fuse/debug state.
#[derive(Debug, Clone)]
pub struct SecureBootState {
    pub secure_boot_enabled: bool,
    pub debug_lock: bool,
    pub rollback_counter: u32,
    pub min_rollback_version: u32,
    pub signature_valid: bool,
    pub jtag_enabled: bool,
    pub swd_enabled: bool,
}

impl SecureBootState {
    pub fn verify_boot(&self, image_version: u32) -> Result<(), String> {
        if !self.secure_boot_enabled {
            return Ok(());
        }
        if self.debug_lock && (self.jtag_enabled || self.swd_enabled) {
            return Err("debug ports must be locked when secure_boot is enabled".into());
        }
        if image_version < self.min_rollback_version {
            return Err(format!(
                "rollback attack: image v{} < min v{}",
                image_version, self.min_rollback_version
            ));
        }
        if !self.signature_valid {
            return Err("boot image signature invalid".into());
        }
        Ok(())
    }
}

// ============================================================
//  (  `cargo test`)
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hamming_weight() {
        assert_eq!(PowerModel::HammingWeight.value(0b1010), 2.0);
        assert_eq!(PowerModel::HammingWeight.value(0), 0.0);
    }

    #[test]
    fn pearson_perfect() {
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let y = vec![2.0, 4.0, 6.0, 8.0];
        assert!((pearson(&x, &y) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn cpa_recovers_key() {
        let (true_key, recovered, corr) = cpa_selftest();
        assert_eq!(true_key, recovered, "CPA failed to recover key byte");
        assert!(corr > 0.5, "correlation too low: {}", corr);
    }

    #[test]
    fn fault_bitflip() {
        let data = vec![0b1010_1010u8, 0b0101_0101];
        let faults = fault_inject(&data, FaultModel::BitFlip { bit: 0 });
        assert_eq!(faults.len(), 2);
        assert_eq!(faults[0].1[0], 0b1010_1011);
        assert_eq!(faults[0].1[1], 0b0101_0101); // unaffected
    }

    #[test]
    fn glitch_scan_offsets() {
        let data = vec![1u8, 2, 3, 4, 5];
        let glitches = glitch_scan(&data, 2);
        // offsets 0..=3
        assert_eq!(glitches.len(), 4);
        assert_eq!(glitches[0].0, 0);
        assert_eq!(glitches[3].0, 3);
    }

    #[test]
    fn secure_boot_rollback() {
        let sb = SecureBootState {
            secure_boot_enabled: true,
            debug_lock: true,
            rollback_counter: 5,
            min_rollback_version: 3,
            signature_valid: true,
            jtag_enabled: false,
            swd_enabled: false,
        };
        assert!(sb.verify_boot(5).is_ok());
        assert!(sb.verify_boot(2).is_err()); // rollback
    }

    #[test]
    fn secure_boot_debug_leak() {
        let sb = SecureBootState {
            secure_boot_enabled: true,
            debug_lock: true,
            rollback_counter: 5,
            min_rollback_version: 3,
            signature_valid: true,
            jtag_enabled: true, //  !
            swd_enabled: false,
        };
        assert!(sb.verify_boot(5).is_err());
    }
}
