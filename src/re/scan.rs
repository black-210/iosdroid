//! ماسحات ثابتة: entropy، استخراج strings، والبحث عن أنماط بايت.

/// بنية تمثل نصاً مستخرجاً من ثنائي.
#[derive(Debug, Clone)]
pub struct StringHit {
    /// الإزاحة داخل البيانات الخام.
    pub offset: u64,
    /// النص المستخرج.
    pub text: String,
}

/// حساب Shannon entropy لبايتات (0.0 = منتظم تماماً، 8.0 = عشوائي/مشفّر).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0;
    for &c in &freq {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        h -= p * p.log2();
    }
    h
}

fn is_ascii_print(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// استخراج السلاسل النصية ASCII بطول أدنى `min_len`.
pub fn scan_ascii(data: &[u8], min_len: usize) -> Vec<StringHit> {
    let mut hits = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if is_ascii_print(b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                hits.push(StringHit {
                    offset: s as u64,
                    text: String::from_utf8_lossy(&data[s..i]).into_owned(),
                });
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len {
            hits.push(StringHit {
                offset: s as u64,
                text: String::from_utf8_lossy(&data[s..]).into_owned(),
            });
        }
    }
    hits
}

/// استخراج سلاسل UTF-16LE (نمط شائع في firmware وiOS binaries).
pub fn scan_utf16le(data: &[u8], min_len: usize) -> Vec<StringHit> {
    let mut hits = Vec::new();
    let mut chars: Vec<u16> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i] as u16;
        let hi = data[i + 1] as u16;
        let c = lo | (hi << 8);
        let printable = c == 0x09 || c == 0x0a || c == 0x0d || (0x20..=0x7e).contains(&c);
        if printable {
            if chars.is_empty() {
                start = i;
            }
            chars.push(c);
        } else {
            if chars.len() >= min_len {
                let s: String = chars.iter().map(|&c| c as u8 as char).collect();
                hits.push(StringHit {
                    offset: start as u64,
                    text: s,
                });
            }
            chars.clear();
        }
        i += 2;
    }
    if chars.len() >= min_len {
        let s: String = chars.iter().map(|&c| c as u8 as char).collect();
        hits.push(StringHit {
            offset: start as u64,
            text: s,
        });
    }
    hits
}

/// دمج ASCII + UTF-16 مع إزالة التكرار حسب (offset, text).
pub fn scan_strings(data: &[u8], min_len: usize) -> Vec<StringHit> {
    let mut all = scan_ascii(data, min_len);
    all.extend(scan_utf16le(data, min_len));
    all.sort_by_key(|h| (h.offset, h.text.clone()));
    all.dedup_by(|a, b| a.offset == b.offset && a.text == b.text);
    all
}

/// إيجاد كل إزاحات تكرار `needle` داخل `data`.
pub fn find_pattern(data: &[u8], needle: &[u8]) -> Vec<u64> {
    if needle.is_empty() || needle.len() > data.len() {
        return Vec::new();
    }
    data.windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i as u64)
        .collect()
}

/// بحث بنصي بسيط (case-insensitive) عبر regex على البيانات النصية.
pub fn find_regex(data: &[u8], pattern: &str) -> Result<Vec<String>, regex::Error> {
    let re = regex::Regex::new(pattern)?;
    let text = String::from_utf8_lossy(data);
    Ok(re.find_iter(&text).map(|m| m.as_str().to_string()).collect())
}
