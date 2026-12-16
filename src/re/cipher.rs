//! محرك فك التشفير — cipher suite كامل بـ pure Rust:
//! XOR (brute-force + known-plaintext), RC4, TEA/XTEA, AES-128-ECB.
//!
//!   `decrypt_attempts`   —  auto pipeline .

use crate::re::algo;
use std::path::Path;

// ============================================================
// XOR
// ============================================================

/// XOR مع مفتاح متكرر.
pub fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

fn printable_score(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' || b == 0)
        .count();
    good as f64 / data.len() as f64
}

///   XOR single-byte brute-force — English-frequency scoring.
///   (key, plaintext, score).
pub fn xor_brute_single(data: &[u8], sample: usize) -> Option<(u8, Vec<u8>, f64)> {
    let sample = &data[..data.len().min(sample)];
    let mut best: Option<(u8, Vec<u8>, f64)> = None;
    for k in 0u8..=255 {
        let dec: Vec<u8> = sample.iter().map(|&b| b ^ k).collect();
        //   : space + vowels/common letters ،   non-printable.
        let mut score = 0.0f64;
        for &b in &dec {
            score += match b {
                b' ' => 4.0,
                b'e' | b'E' | b't' | b'T' | b'a' | b'A' | b'o' | b'O' | b'i' | b'I' | b'n' | b'N' => 2.0,
                b's' | b'S' | b'h' | b'H' | b'r' | b'R' | b'd' | b'D' | b'l' | b'L' | b'u' | b'U' => 1.0,
                0x20..=0x7e => 0.3,
                b'\n' | b'\r' | b'\t' => 1.0,
                0x00 => 0.0,
                _ => -3.0,
            };
        }
        let score = score / dec.len().max(1) as f64;
        if best.as_ref().map_or(true, |(_, _, s)| score > *s) {
            best = Some((k, dec, score));
        }
    }
    best
}

/// XOR multi-byte brute-force — frequency analysis لكل عمود.
///   key_len  ..
pub fn xor_brute_multi(data: &[u8], key_len: usize) -> Vec<u8> {
    //   XOR key    space/text —  'e' 0x65.
    let mut key = vec![0u8; key_len];
    for col in 0..key_len {
        let mut best_k = 0u8;
        let mut best_score = 0.0f64;
        for k in 0u8..=255u8 {
            let mut score = 0.0;
            for (i, &b) in data.iter().enumerate().skip(col).step_by(key_len).take(512) {
                let p = b ^ k;
                score += match p {
                    b'e' | b'E' | b't' | b'a' | b'o' | b'i' | b'n' | b' ' => 1.0,
                    0x20..=0x7e => 0.2,
                    _ => -0.5,
                };
                let _ = i;
            }
            if score > best_score {
                best_score = score;
                best_k = k;
            }
        }
        key[col] = best_k;
    }
    key
}

/// XOR known-plaintext: key = ciphertext ⊕ plaintext,  key_len.
pub fn xor_known_plaintext(ct: &[u8], pt: &[u8], key_len: usize) -> Vec<u8> {
    let n = ct.len().min(pt.len()).min(key_len);
    (0..n).map(|i| ct[i] ^ pt[i]).collect()
}

// ============================================================
// RC4
// ============================================================

fn rc4_keystream(key: &[u8], n: usize) -> Vec<u8> {
    let mut s: [u8; 256] = [0; 256];
    for i in 0..256 {
        s[i] = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(n);
    let (mut i, mut j) = (0usize, 0usize);
    for _ in 0..n {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        out.push(s[(s[i] as usize + s[j] as usize) & 0xFF]);
    }
    out
}

/// RC4 — encrypt/decrypt (mتماثل).
pub fn rc4(data: &[u8], key: &[u8]) -> Vec<u8> {
    let ks = rc4_keystream(key, data.len());
    data.iter().zip(ks).map(|(&b, k)| b ^ k).collect()
}

// ============================================================
// TEA / XTEA
// ============================================================

const TEA_DELTA: u32 = 0x9E3779B9;
const TEA_ROUNDS: u32 = 32;

fn tea_decrypt_block(v0: u32, v1: u32, key: &[u32; 4]) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut sum = TEA_DELTA.wrapping_mul(TEA_ROUNDS);
    for _ in 0..TEA_ROUNDS {
        v1 = v1.wrapping_sub(
            ((v0 << 4).wrapping_add(key[2]))
                ^ v0.wrapping_add(sum)
                ^ ((v0 >> 5).wrapping_add(key[3])),
        );
        v0 = v0.wrapping_sub(
            ((v1 << 4).wrapping_add(key[0]))
                ^ v1.wrapping_add(sum)
                ^ ((v1 >> 5).wrapping_add(key[1])),
        );
        sum = sum.wrapping_sub(TEA_DELTA);
    }
    (v0, v1)
}

fn xtea_decrypt_block(v0: u32, v1: u32, key: &[u32; 4]) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut sum = TEA_DELTA.wrapping_mul(TEA_ROUNDS);
    for _ in 0..TEA_ROUNDS {
        v1 = v1.wrapping_sub(
            ((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0) ^ sum.wrapping_add(key[(sum >> 11) as usize & 3]),
        );
        sum = sum.wrapping_sub(TEA_DELTA);
        v0 = v0.wrapping_sub(
            ((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1) ^ sum.wrapping_add(key[sum as usize & 3]),
        );
    }
    (v0, v1)
}

/// TEA/XTEA decrypt —   8- ، key 16  (4×u32 little-endian).
pub fn tea_decrypt(data: &[u8], key: &[u8], xtea: bool) -> Result<Vec<u8>, String> {
    if key.len() != 16 {
        return Err("TEA/XTEA key must be 16 bytes".into());
    }
    let mut k = [0u32; 4];
    for i in 0..4 {
        k[i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    let n = data.len() / 8;
    let mut out = Vec::with_capacity(n * 8);
    for i in 0..n {
        let off = i * 8;
        let v0 = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let v1 = u32::from_be_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        let (d0, d1) = if xtea { xtea_decrypt_block(v0, v1, &k) } else { tea_decrypt_block(v0, v1, &k) };
        out.extend_from_slice(&d0.to_be_bytes());
        out.extend_from_slice(&d1.to_be_bytes());
    }
    Ok(out)
}

// ============================================================
// AES-128-ECB (decrypt) —   GF(2^8)   sbox
// ============================================================

fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b) = (a as u16, b as u16);
    let mut p = 0u16;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x11b;
        }
        b >>= 1;
    }
    p as u8
}

fn gf_pow(mut a: u8, mut n: u32) -> u8 {
    let mut r = 1u8;
    while n > 0 {
        if n & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        n >>= 1;
    }
    r
}

fn rotl8(x: u8, n: u32) -> u8 {
    x.rotate_left(n)
}

fn sbox_gen() -> [u8; 256] {
    let mut s = [0u8; 256];
    for i in 0..256u16 {
        let inv = if i == 0 { 0 } else { gf_pow(i as u8, 254) };
        let b = inv;
        s[i as usize] = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
    }
    s
}

fn inv_sbox_gen() -> [u8; 256] {
    let s = sbox_gen();
    let mut inv = [0u8; 256];
    for (i, &v) in s.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    inv
}

fn aes_tables() -> (&'static [u8; 256], &'static [u8; 256]) {
    static S: OnceLock<[u8; 256]> = OnceLock::new();
    static IS: OnceLock<[u8; 256]> = OnceLock::new();
    (S.get_or_init(sbox_gen), IS.get_or_init(inv_sbox_gen))
}

use std::sync::OnceLock;

/// AES S-box    (    side-channel  CPA).
pub fn aes_sbox() -> &'static [u8; 256] {
    aes_tables().0
}

fn aes_key_expand(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let (sbox, _) = aes_tables();
    let mut rk = [[0u8; 16]; 11];
    //    expansion: w[i] = w[i-4] ^ g(w[i-1]) every 4, else w[i-4]^w[i-1]
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
    }
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [sbox[t[1] as usize] ^ rcon_at(i / 4), sbox[t[2] as usize], sbox[t[3] as usize], sbox[t[0] as usize]];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    for r in 0..11 {
        for c in 0..4 {
            for row in 0..4 {
                rk[r][4 * c + row] = w[4 * r + c][row];
            }
        }
    }
    rk
}

fn rcon_at(n: usize) -> u8 {
    let mut r = 1u8;
    for _ in 1..n {
        r = gf_mul(r, 2);
    }
    r
}

/// AES-128-ECB decrypt —   16  key.
pub fn aes128_ecb_decrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 16 {
        return Err("AES-128 key must be 16 bytes".into());
    }
    let mut k = [0u8; 16];
    k.copy_from_slice(key);
    let rk = aes_key_expand(&k);
    let (sbox, inv_sbox) = aes_tables();
    let _ = sbox;

    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        out.extend_from_slice(&aes_decrypt_block(chunk, &rk, inv_sbox));
    }
    Ok(out)
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[4 * c + r] = t[4 * ((c + 4 - r) % 4) + r];
        }
    }
}

fn inv_sub_bytes(s: &mut [u8; 16], inv_sbox: &[u8; 256]) {
    for b in s.iter_mut() {
        *b = inv_sbox[*b as usize];
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

fn aes_decrypt_block(block: &[u8], rk: &[[u8; 16]; 11], inv_sbox: &[u8; 256]) -> [u8; 16] {
    let mut s = [0u8; 16];
    s.copy_from_slice(block);
    add_round_key(&mut s, &rk[10]);
    for round in (1..10).rev() {
        inv_shift_rows(&mut s);
        inv_sub_bytes(&mut s, inv_sbox);
        add_round_key(&mut s, &rk[round]);
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    inv_sub_bytes(&mut s, inv_sbox);
    add_round_key(&mut s, &rk[0]);
    s
}

// ============================================================
// Auto-decrypt pipeline
// ============================================================

#[derive(Debug, Clone)]
pub struct DecryptCandidate {
    pub method: String,
    pub key: String,
    pub plaintext: Vec<u8>,
    pub score: f64,
}

///   auto —   XOR/RC4/TEA/XTEA/AES.
/// `aes_key`/`tea_key`   Some  .
pub fn decrypt_attempts(
    data: &[u8],
    rc4_keys: &[&[u8]],
    tea_key: Option<&[u8]>,
    aes_key: Option<&[u8]>,
) -> Vec<DecryptCandidate> {
    let mut out = Vec::new();
    let sample_len = data.len().min(4096);

    // 1) XOR single-byte
    if let Some((k, _pt, score)) = xor_brute_single(&data[..sample_len], sample_len) {
        if score > 0.5 {
            out.push(DecryptCandidate {
                method: "xor-single".into(),
                key: format!("0x{:02x}", k),
                plaintext: xor(&data[..sample_len], &[k]),
                score,
            });
        }
    }

    // 2) RC4 with provided keys
    for key in rc4_keys {
        let pt = rc4(&data[..sample_len], key);
        let score = printable_score(&pt);
        if score > 0.5 {
            out.push(DecryptCandidate {
                method: "rc4".into(),
                key: algo::hex_encode(key),
                plaintext: pt,
                score,
            });
        }
    }

    // 3) TEA/XTEA
    if let Some(key) = tea_key {
        if key.len() == 16 {
            for xtea in [false, true] {
                if let Ok(pt) = tea_decrypt(&data[..sample_len.min(data.len() / 8 * 8)], key, xtea) {
                    let score = printable_score(&pt);
                    if score > 0.5 {
                        out.push(DecryptCandidate {
                            method: if xtea { "xtea".into() } else { "tea".into() },
                            key: algo::hex_encode(key),
                            plaintext: pt,
                            score,
                        });
                    }
                }
            }
        }
    }

    // 4) AES-128-ECB
    if let Some(key) = aes_key {
        if key.len() == 16 {
            if let Ok(pt) = aes128_ecb_decrypt(&data[..sample_len / 16 * 16], key) {
                let score = printable_score(&pt);
                if score > 0.5 {
                    out.push(DecryptCandidate {
                        method: "aes-128-ecb".into(),
                        key: algo::hex_encode(key),
                        plaintext: pt,
                        score,
                    });
                }
            }
        }
    }

    out.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());
    out
}

///   ملف كامل  —   decrypt_attempts   .
pub fn decrypt_file_auto(path: &Path) -> Result<Vec<DecryptCandidate>, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    //  RC4 keys    (   embedded/keyfile).
    let rc4_keys: Vec<&[u8]> = vec![b"password", b"iosdroid", b"key", b"1234"];
    Ok(decrypt_attempts(&data, &rc4_keys, None, None))
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_roundtrip() {
        let data = b"hello world, this is a secret message!!";
        let key = b"KEY";
        let ct = xor(data, key);
        assert_ne!(ct, data);
        assert_eq!(xor(&ct, key), data);
    }

    #[test]
    fn xor_brute_finds_key() {
        let pt = b"This is a plain English text that should be easily recovered by brute force!!!";
        let key = 0x42u8;
        let ct: Vec<u8> = pt.iter().map(|&b| b ^ key).collect();
        let (found, dec, score) = xor_brute_single(&ct, ct.len()).unwrap();
        assert_eq!(found, key);
        assert_eq!(dec, pt.to_vec());
        assert!(score > 0.9);
    }

    #[test]
    fn rc4_known_vector() {
        // RFC 6229-style: RC4("Key", "Plaintext") = BBF316E8D940AF0AD3
        let out = rc4(b"Plaintext", b"Key");
        assert_eq!(algo::hex_encode(&out[..8]), "bbf316e8d940af0a");
        assert_eq!(algo::hex_encode(&out[8..]), "d3");
        // decrypt = encrypt
        assert_eq!(rc4(&out, b"Key"), b"Plaintext");
    }

    #[test]
    fn aes_debug_keyexpand() {
        let key: [u8; 16] = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
        let rk = aes_key_expand(&key);
        eprintln!("rk[1] = {}", algo::hex_encode(&rk[1]));
        eprintln!("rk[2] = {}", algo::hex_encode(&rk[2]));
        // FIPS-197 C.1 known round key 1 (column-major):
        // d6aa74fd d2af72fa da978158 97ff3c96 68f4b4a4 46d22bb4 1b70f63a e1f81d38 ...
        let ct = algo::hex_decode("69c4e0d86a7b0430d8cdb78070b4c55a").unwrap();
        let pt = aes128_ecb_decrypt(&ct, &key).unwrap();
        eprintln!("pt = {}", algo::hex_encode(&pt));
    }

    #[test]
    fn aes_fips197_vector() {
        // FIPS-197 Appendix B/C: AES-128 decrypt
        // key = 000102...0f, ct = 69c4e0d86a7b0430d8cdb78070b4c55a
        // pt = 00112233445566778899aabbccddeeff
        let key: Vec<u8> = (0..16).collect();
        let ct = algo::hex_decode("69c4e0d86a7b0430d8cdb78070b4c55a").unwrap();
        let pt = aes128_ecb_decrypt(&ct, &key).unwrap();
        assert_eq!(algo::hex_encode(&pt), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn aes_sbox_first_entries() {
        let s = aes_sbox();
        assert_eq!(s[0x00], 0x63);
        assert_eq!(s[0x53], 0xed);
    }

    #[test]
    fn tea_xtea_roundtrip_self() {
        //   (  encrypt) —   decrypt
        //  encrypt   ,  decrypt  roundtrip  block.
        let key = [0x2bu32, 0x47, 0x19, 0x38];
        let v0 = 0x12345678u32;
        let v1 = 0x9abcdef0u32;
        //   TEA encrypt (    decrypt)
        let mut sum = 0u32;
        let (mut e0, mut e1) = (v0, v1);
        for _ in 0..32 {
            sum = sum.wrapping_add(TEA_DELTA);
            e0 = e0.wrapping_add(((e1 << 4).wrapping_add(key[0])) ^ e1.wrapping_add(sum) ^ ((e1 >> 5).wrapping_add(key[1])));
            e1 = e1.wrapping_add(((e0 << 4).wrapping_add(key[2])) ^ e0.wrapping_add(sum) ^ ((e0 >> 5).wrapping_add(key[3])));
        }
        //  big-endian block
        let mut block = Vec::new();
        block.extend_from_slice(&e0.to_be_bytes());
        block.extend_from_slice(&e1.to_be_bytes());
        let key_bytes: Vec<u8> = key.iter().flat_map(|k| k.to_le_bytes()).collect();
        let dec = tea_decrypt(&block, &key_bytes, false).unwrap();
        assert_eq!(&dec[0..4], &v0.to_be_bytes());
        assert_eq!(&dec[4..8], &v1.to_be_bytes());
    }
}
