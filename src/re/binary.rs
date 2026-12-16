//! تحليل الملفات الثنائية متعددة الصيغ عبر `goblin`:
//! ELF (Linux/Android)، Mach-O (iOS/macOS)، PE (Windows)، Archive.

use goblin::{elf::Elf, mach::Mach, pe::PE, Object};

use crate::re::scan::{self, StringHit};

/// صيغة الملف المكتشفة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    MachO,
    Pe,
    Archive,
    Unknown,
}

/// معلومات قسم واحد.
#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    /// عنوان الذاكرة الافتراضي (VMA).
    pub addr: u64,
    /// إزاحة الملف الخام.
    pub offset: u64,
    pub size: u64,
    /// entropy القسم — مؤشر قوي على التشفير/الضغط.
    pub entropy: f64,
}

/// ملخص تحليل كامل لملف ثنائي.
#[derive(Debug)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub arch: String,
    pub bits: u32,
    /// نقطة الدخول (entry point).
    pub entry: u64,
    /// الصورة الأساسية (ASLR slide base).
    pub image_base: u64,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    /// سلاسل نصية مستخرجة (بحد أدنى 6 أحرف).
    pub strings: Vec<StringHit>,
    /// البيانات الخام للملف كاملاً.
    pub data: Vec<u8>,
}

fn section_entropy(data: &[u8], offset: u64, size: u64) -> f64 {
    let start = (offset as usize).min(data.len());
    let end = ((offset + size) as usize).min(data.len());
    if end <= start {
        return 0.0;
    }
    scan::entropy(&data[start..end])
}

fn analyze_elf(elf: &Elf, data: &[u8]) -> (Vec<SectionInfo>, Vec<String>, Vec<String>, u64, u64, u32) {
    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        let name = elf
            .shdr_strtab
            .get_at(sh.sh_name)
            .unwrap_or("")
            .to_string();
        if name.is_empty() || sh.sh_size == 0 {
            continue;
        }
        sections.push(SectionInfo {
            name,
            addr: sh.sh_addr,
            offset: sh.sh_offset,
            size: sh.sh_size,
            entropy: section_entropy(data, sh.sh_offset, sh.sh_size),
        });
    }

    // imports: رموز ديناميكية غير معرّفة (SHN_UNDEF)
    let mut imports = Vec::new();
    let undef = goblin::elf::section_header::SHN_UNDEF as usize;
    for sym in elf.dynsyms.iter() {
        if sym.st_shndx == undef {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    imports.push(name.to_string());
                }
            }
        }
    }
    // exports: رموز ديناميكية معرّفة (global/weak binding)
    let mut exports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if sym.st_shndx != undef && matches!(sym.st_info >> 4, 1 | 2) {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    exports.push(name.to_string());
                }
            }
        }
    }
    let bits = if elf.is_64 { 64 } else { 32 };
    (sections, imports, exports, elf.entry, elf.header.e_entry as u64, bits)
}

fn analyze_macho(macho: &goblin::mach::MachO, data: &[u8]) -> (Vec<SectionInfo>, Vec<String>, Vec<String>, u64, u64, u32) {
    let mut sections = Vec::new();
    for seg in &macho.segments {
        if let Ok(segs) = seg.sections() {
            for (s, _data) in segs {
                let name = String::from_utf8_lossy(&s.sectname[..])
                    .trim_end_matches('\0')
                    .to_string();
                sections.push(SectionInfo {
                    name: format!("{}:{}", String::from_utf8_lossy(&s.segname[..]).trim_end_matches('\0'), name),
                    addr: s.addr,
                    offset: s.offset as u64,
                    size: s.size,
                    entropy: section_entropy(data, s.offset as u64, s.size),
                });
            }
        }
    }

    let mut imports = Vec::new();
    let mut exports = Vec::new();
    if let Ok(imps) = macho.imports() {
        imports = imps.iter().map(|i| i.name.to_string()).collect();
    }
    if let Ok(exps) = macho.exports() {
        exports = exps
            .iter()
            .map(|e| e.name.clone())
            .collect();
    }
    let base = macho.segments.iter().map(|s| s.vmaddr).min().unwrap_or(0);
    (sections, imports, exports, 0, base, if macho.is_64 { 64 } else { 32 })
}

fn analyze_pe(pe: &PE<'_>, data: &[u8]) -> (Vec<SectionInfo>, Vec<String>, Vec<String>, u64, u64, u32) {
    let mut sections = Vec::new();
    for s in &pe.sections {
        let name = String::from_utf8_lossy(&s.name[..])
            .trim_end_matches('\0')
            .to_string();
        let raw_size = if s.size_of_raw_data > 0 { s.size_of_raw_data as u64 } else { s.virtual_size as u64 };
        sections.push(SectionInfo {
            name,
            addr: pe.image_base as u64 + s.virtual_address as u64,
            offset: s.pointer_to_raw_data as u64,
            size: raw_size,
            entropy: section_entropy(data, s.pointer_to_raw_data as u64, raw_size),
        });
    }

    let imports: Vec<String> = pe
        .imports
        .iter()
        .map(|i| format!("{}.{}", i.dll, i.name))
        .collect();
    let exports: Vec<String> = pe
        .exports
        .iter()
        .map(|e| e.name.map(|n| n.trim_end_matches('\0').to_string()).unwrap_or_default())
        .collect();

    (sections, imports, exports, pe.entry as u64, pe.image_base as u64, if pe.is_64 { 64 } else { 32 })
}

impl BinaryInfo {
    /// تحميل وتحليل ملف من مسار.
    pub fn load(path: &str) -> std::io::Result<Self> {
        let data = std::fs::read(path)?;
        Self::from_bytes(&data)
    }

    /// تحليل بايتات خام.
    pub fn from_bytes(data: &[u8]) -> std::io::Result<Self> {
        let obj = Object::parse(data).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("goblin parse error: {e}"))
        })?;

        let strings = scan::scan_strings(data, 6);
        let (format, arch, bits, entry, image_base, sections, imports, exports) = match &obj {
            Object::Elf(elf) => {
                let (sections, imports, exports, elf_entry, _e_entry, bits) = analyze_elf(elf, data);
                (BinaryFormat::Elf, format!("{:?}", elf.header.e_machine), bits, elf_entry, 0, sections, imports, exports)
            }
            Object::Mach(mach) => match mach {
                Mach::Binary(macho) => {
                    let (sections, imports, exports, _entry, base, bits) = analyze_macho(macho, data);
                    (BinaryFormat::MachO, "arm64/arm".to_string(), bits, 0, base, sections, imports, exports)
                }
                Mach::Fat(_) => (
                    BinaryFormat::MachO,
                    "fat".to_string(),
                    0,
                    0,
                    0,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
            },
            Object::PE(pe) => {
                let (sections, imports, exports, entry, base, bits) = analyze_pe(pe, data);
                (BinaryFormat::Pe, format!("{:?}", pe.header.coff_header.machine), bits, entry, base, sections, imports, exports)
            }
            Object::Archive(_) => (
                BinaryFormat::Archive,
                "archive".to_string(),
                0,
                0,
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Object::Unknown(_) => (
                BinaryFormat::Unknown,
                "unknown".to_string(),
                0,
                0,
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            _ => (
                BinaryFormat::Unknown,
                "unknown".to_string(),
                0,
                0,
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        };

        Ok(Self {
            format,
            arch,
            bits,
            entry,
            image_base,
            sections,
            imports,
            exports,
            strings,
            data: data.to_vec(),
        })
    }
}
