//! محمّل صور الـ firmware:
//! - ملف خام (.bin) مع عنوان أساسي
//! - Intel HEX (.hex)
//! - ELF — استخراج مقاطع PT_LOAD كـ segments

use goblin::elf::program_header::PT_LOAD;

/// مقطع واحد من الصورة (address → bytes).
#[derive(Debug, Clone)]
pub struct FirmwareSegment {
    pub vaddr: u64,
    pub data: Vec<u8>,
}

/// صورة firmware محمّلة في الذاكرة الافتراضية.
#[derive(Debug)]
pub struct FirmwareImage {
    /// العنوان الأساسي الافتراضي (أصغر vaddr).
    pub base: u64,
    /// نقطة الدخول (entry) إن وُجدت.
    pub entry: u64,
    pub segments: Vec<FirmwareSegment>,
}

impl FirmwareImage {
    /// حجم إجمالي يغطي كل المقاطع.
    pub fn size(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.vaddr + s.data.len() as u64)
            .max()
            .unwrap_or(self.base)
            .saturating_sub(self.base)
    }

    /// تحميل صورة من مسار — يكتشف الصيغة تلقائياً.
    pub fn load(path: &str, default_base: u64) -> std::io::Result<Self> {
        let data = std::fs::read(path)?;
        let lower = path.to_lowercase();
        if lower.ends_with(".hex") || lower.ends_with(".ihex") {
            Self::from_ihex(&data, default_base)
        } else if looks_like_elf(&data) {
            Self::from_elf(&data)
        } else {
            Ok(Self::from_raw(&data, default_base, default_base))
        }
    }

    /// صورة خام بقطعة واحدة.
    pub fn from_raw(data: &[u8], base: u64, entry: u64) -> Self {
        Self {
            base,
            entry,
            segments: vec![FirmwareSegment {
                vaddr: base,
                data: data.to_vec(),
            }],
        }
    }

    /// Intel HEX: سجلات `:LLAAAATT[DD...]CC`.
    pub fn from_ihex(data: &[u8], default_base: u64) -> std::io::Result<Self> {
        let text = String::from_utf8_lossy(data);
        let mut segments: Vec<FirmwareSegment> = Vec::new();
        let mut cur_addr: u64 = 0;
        let mut cur_data: Vec<u8> = Vec::new();
        let mut upper_base: u64 = 0; // extended linear address (record 04)
        let entry = default_base;

        for line in text.lines() {
            let line = line.trim();
            if !line.starts_with(':') {
                continue;
            }
            let bytes = hex_decode(&line[1..])
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad ihex line"))?;
            if bytes.len() < 5 {
                continue;
            }
            let count = bytes[0] as usize;
            let addr16 = u16::from_be_bytes([bytes[1], bytes[2]]) as u64;
            let rtype = bytes[3];
            let payload = &bytes[4..4 + count.min(bytes.len() - 4)];

            match rtype {
                0x00 => {
                    // data
                    let addr = upper_base + addr16;
                    if cur_data.is_empty() {
                        cur_addr = addr;
                    }
                    // إذا قفز العنوان نُغلق المقطع السابق
                    if !cur_data.is_empty() && addr != cur_addr + cur_data.len() as u64 {
                        segments.push(FirmwareSegment {
                            vaddr: cur_addr,
                            data: std::mem::take(&mut cur_data),
                        });
                        cur_addr = addr;
                    }
                    cur_data.extend_from_slice(payload);
                }
                0x01 => {
                    // EOF
                    if !cur_data.is_empty() {
                        segments.push(FirmwareSegment {
                            vaddr: cur_addr,
                            data: std::mem::take(&mut cur_data),
                        });
                    }
                }
                0x04 => {
                    // Extended Linear Address
                    if payload.len() >= 2 {
                        upper_base = ((payload[0] as u64) << 8 | payload[1] as u64) << 16;
                    }
                }
                0x05 => {
                    // Extended Segment Address
                    if payload.len() >= 2 {
                        upper_base = (((payload[0] as u64) << 8 | payload[1] as u64) as u64) << 4;
                    }
                }
                _ => {}
            }
        }
        if !cur_data.is_empty() {
            segments.push(FirmwareSegment {
                vaddr: cur_addr,
                data: cur_data,
            });
        }

        let base = segments.iter().map(|s| s.vaddr).min().unwrap_or(default_base);
        Ok(Self {
            base,
            entry,
            segments,
        })
    }

    /// استخراج PT_LOAD segments من ELF.
    pub fn from_elf(data: &[u8]) -> std::io::Result<Self> {
        let elf = goblin::elf::Elf::parse(data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("elf parse: {e}")))?;

        let mut segments = Vec::new();
        for ph in &elf.program_headers {
            if ph.p_type != PT_LOAD {
                continue;
            }
            let start = ph.p_offset as usize;
            let end = (ph.p_offset + ph.p_filesz) as usize;
            if end > data.len() || start > end {
                continue;
            }
            segments.push(FirmwareSegment {
                vaddr: ph.p_vaddr,
                data: data[start..end].to_vec(),
            });
        }

        if segments.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no PT_LOAD segments",
            ));
        }

        let base = segments.iter().map(|s| s.vaddr).min().unwrap_or(0);
        Ok(Self {
            base,
            entry: elf.entry,
            segments,
        })
    }

    /// تحميل الصورة إلى `Emulator` (يعيّن الذاكرة ويكتب البيانات).
    /// يتطلب ميزة `emulate`.
    #[cfg(feature = "emulate")]
    pub fn load_into(&self, emu: &mut crate::re::emulate::Emulator) -> Result<(), String> {
        use unicorn_engine::unicorn_const::Prot;
        for seg in &self.segments {
            let aligned_base = seg.vaddr & !0xfff;
            let end = seg.vaddr + seg.data.len() as u64;
            let aligned_size = ((end - aligned_base) + 0xfff) & !0xfff;
            emu.mem_map(aligned_base, aligned_size, Prot::ALL)?;
            // نكتب عند vaddr الفعلي (قد لا يكون aligned)
            emu.mem_write(seg.vaddr, &seg.data)?;
        }
        Ok(())
    }
}

fn looks_like_elf(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"\x7fELF"
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}
