//! إطار عمل شامل للهندسة العكسية (Firmware / Binary / Emulation / MMIO).
//!
//! الوحدات:
//! - [`binary`]  : تحليل ELF / Mach-O / PE (أقسام، رموز، imports/exports)
//! - [`scan`]    : entropy، استخراج strings، البحث عن أنماط
//! - [`disasm`]  : تفكيك وتجميع ARM64
//! - [`emulate`] : محاكاة تنفيذ عبر Unicorn مع tracing وكسر التنفيذ
//! - [`mmio`]    : ناقل عتاد Memory-Mapped I/O وأجهزة جاهزة (UART, GPIO, Timer)
//! - [`firmware`] : تحميل firmware خام / Intel HEX / مقاطع ELF
//! - [`symbolic`] : مساعدات Z3 للحل الرمزي
//! - [`report`]  : تجميع النتائج في تقرير موحد
//! - [`algo`]    : محرك خوارزميات (CRC32/Adler32/FNV/DJB2/Murmur, SHA-256, MD5, Base64, Hex, Boyer-Moore)
//! - [`cipher`]  : فك تشفير (XOR brute-force, RC4, TEA/XTEA, AES-128-ECB) + auto pipeline
//! - [`sidechannel`] : هجمات قنوات جانبية فيزيائية (CPA/DPA, fault injection, glitch, secure boot)
//! - [`shellcode`] : كشف shellcode + ROP gadgets (x86/ARM64)
//! - [`physvuln`]  : ثغرات فيزيائية + مخطط هجمات على العتاد
//! - [`arch`]      : خريطة معالج ARM64 (سجلات, sysregs, فيكتورات, ميزات)

pub mod algo;
pub mod arch;
pub mod binary;
pub mod cipher;
pub mod decompile;
pub mod disasm;
#[cfg(feature = "emulate")]
pub mod emulate;
pub mod firmware;
pub mod hwsec;
pub mod mmio;
pub mod physvuln;
pub mod report;
pub mod scan;
pub mod shellcode;
pub mod sidechannel;
#[cfg(feature = "symbolic")]
pub mod symbolic;

/// نقطة دخول موحدة لإطار العمل.
pub struct Framework {
    pub binary: Option<binary::BinaryInfo>,
    pub firmware: Option<firmware::FirmwareImage>,
    pub report: report::Report,
}

impl Framework {
    pub fn new() -> Self {
        Self {
            binary: None,
            firmware: None,
            report: report::Report::new("iosdroid-re"),
        }
    }

    /// تحليل ملف ثنائي كامل وإنتاج ملخص.
    pub fn analyze_path(&mut self, path: &str) -> Result<(), String> {
        let info = binary::BinaryInfo::load(path).map_err(|e| e.to_string())?;
        self.report.add_section(
            "binary",
            &format!(
                "format={:?} arch={} bits={} entry=0x{:x} base=0x{:x} sections={} strings={}",
                info.format,
                info.arch,
                info.bits,
                info.entry,
                info.image_base,
                info.sections.len(),
                info.strings.len()
            ),
        );
        for s in &info.strings {
            self.report.add_line("strings", &format!("0x{:08x} {}", s.offset, s.text));
        }
        self.binary = Some(info);
        Ok(())
    }

    /// تحميل صورة firmware إلى عنوان أساسي.
    pub fn load_firmware(&mut self, path: &str, base: u64) -> Result<(), String> {
        let img = firmware::FirmwareImage::load(path, base).map_err(|e| e.to_string())?;
        self.report.add_section(
            "firmware",
            &format!("base=0x{:x} size=0x{:x} segments={} entry=0x{:x}", img.base, img.size(), img.segments.len(), img.entry),
        );
        self.firmware = Some(img);
        Ok(())
    }
}

impl Default for Framework {
    fn default() -> Self {
        Self::new()
    }
}
