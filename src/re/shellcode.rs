//! كشف الـ shellcode و ROP gadgets —  heuristic  حقيقي.
//!
//!   - NOP sled detection (x86 + ARM64)
//!   - syscall/int patterns
//!   - opcode histogram anomaly
//!   - ROP gadget finder (x86 + ARM64)

/// نتيجة كشف.
#[derive(Debug, Clone)]
pub struct ShellcodeHit {
    pub offset: usize,
    pub kind: &'static str,
    pub confidence: f32,
    pub detail: String,
}

///  heuristic على buffer.
pub fn scan_shellcode(data: &[u8]) -> Vec<ShellcodeHit> {
    let mut hits = Vec::new();

    // 1) NOP sleds — x86 0x90, ARM64 NOP = 0xd503201f
    hits.extend(find_nop_sled_x86(data));
    hits.extend(find_nop_sled_arm64(data));

    // 2) syscall/int patterns (x86)
    for (i, w) in data.windows(2).enumerate() {
        if w == [0x0f, 0x05] {
            // syscall
            hits.push(ShellcodeHit {
                offset: i,
                kind: "syscall",
                confidence: 0.6,
                detail: "x86-64 syscall instruction".into(),
            });
        }
        if w[0] == 0xcd && w[1] < 0x80 {
            hits.push(ShellcodeHit {
                offset: i,
                kind: "int",
                confidence: 0.5,
                detail: format!("int 0x{:02x}", w[1]),
            });
        }
    }
    //   int3 breakpoints
    let bp = data.iter().filter(|&&b| b == 0xcc).count();
    if bp > 8 {
        hits.push(ShellcodeHit {
            offset: 0,
            kind: "breakpoint-sled",
            confidence: 0.4,
            detail: format!("{} int3 (0xcc) bytes", bp),
        });
    }

    // 3)   decode-   (xor/sub/rol chains)
    hits.extend(find_decoder_stubs(data));

    // 4)   execve shellcode signature (x86-64)
    if data.windows(4).any(|w| w == [0x48, 0x31, 0xd2, 0x48])
        && data.windows(2).any(|w| w == [0x0f, 0x05])
    {
        hits.push(ShellcodeHit {
            offset: 0,
            kind: "execve-pattern",
            confidence: 0.85,
            detail: "xor rdx,rdx + syscall — classic execve shellcode".into(),
        });
    }

    // 5) entropy anomaly —   code    high
    let ent = crate::re::scan::entropy(data);
    if ent > 6.5 && data.len() > 64 {
        hits.push(ShellcodeHit {
            offset: 0,
            kind: "high-entropy",
            confidence: 0.5,
            detail: format!("entropy {:.2} —   packed/encrypted", ent),
        });
    }

    hits.sort_by(|a, b| b.confidence.partial_cmp(&a.confidence).unwrap());
    hits
}

fn find_nop_sled_x86(data: &[u8]) -> Vec<ShellcodeHit> {
    let mut out = Vec::new();
    let mut run = 0usize;
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == 0x90 {
            if run == 0 {
                start = i;
            }
            run += 1;
        } else {
            if run >= 16 {
                out.push(ShellcodeHit {
                    offset: start,
                    kind: "nop-sled-x86",
                    confidence: (run.min(64) as f32) / 64.0 * 0.7 + 0.2,
                    detail: format!("{} consecutive NOP (0x90)", run),
                });
            }
            run = 0;
        }
    }
    out
}

fn find_nop_sled_arm64(data: &[u8]) -> Vec<ShellcodeHit> {
    // ARM64 NOP = 0xd503201f little-endian = 1f 20 03 d5
    let nop: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];
    let mut out = Vec::new();
    let mut run = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if data[i..i + 4] == nop {
            if run == 0 {
                start = i;
            }
            run += 1;
            i += 4;
        } else {
            if run >= 8 {
                out.push(ShellcodeHit {
                    offset: start,
                    kind: "nop-sled-arm64",
                    confidence: (run.min(32) as f32) / 32.0 * 0.7 + 0.2,
                    detail: format!("{} consecutive ARM64 NOPs", run),
                });
            }
            run = 0;
            i += 4;
        }
    }
    out
}

///   decoder stub: xor/sub/rol/add ش  byte.
fn find_decoder_stubs(data: &[u8]) -> Vec<ShellcodeHit> {
    let mut out = Vec::new();
    // x86:  0x30/0x32/0x34 (xor) + 0xc0/0xc1 (rol/ror) + 0x04/0x2c (add/sub)
    let mut score = 0usize;
    let mut region_start = 0usize;
    for i in 0..data.len().saturating_sub(8) {
        let w = &data[i..i + 8];
        let has_xor = w.iter().any(|&b| b == 0x30 || b == 0x32 || b == 0x34 || b == 0x80);
        let has_rotate = w.iter().any(|&b| b == 0xc0 || b == 0xc1 || b == 0xd0 || b == 0xd1);
        let has_addsub = w.iter().any(|&b| b == 0x04 || b == 0x2c || b == 0x83);
        let has_jmp = w.iter().any(|&b| b == 0xeb || b == 0xe9 || b == 0x74 || b == 0x75);
        if has_xor && has_rotate && has_addsub {
            score += 1;
            region_start = i;
        }
        if score >= 3 && has_jmp {
            out.push(ShellcodeHit {
                offset: region_start,
                kind: "decoder-stub",
                confidence: 0.7,
                detail: "xor+rotate+add+loop —   decoder stub".into(),
            });
            score = 0;
        }
    }
    out
}

// ============================================================
// ROP gadgets
// ============================================================

/// ROP gadget —   ret/jmp.
#[derive(Debug, Clone)]
pub struct Gadget {
    pub offset: usize,
    pub arch: &'static str,
    pub bytes: Vec<u8>,
    pub asm: String,
    pub kind: &'static str,
}

///  x86 gadgets —   `pop rXX; ret`, `ret`, `jmp rsp`, etc.
pub fn find_rop_gadgets_x86(data: &[u8], max_gadget: usize) -> Vec<Gadget> {
    let mut gadgets = Vec::new();
    // x86 pop opcode order: 58=rax 59=rcx 5a=rdx 5b=rbx 5c=rsp 5d=rbp 5e=rsi 5f=rdi
    let regs = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];

    for i in 0..data.len().saturating_sub(1) {
        //   `pop rXX; ret` = 0x58-0x5f + 0xc3, أو 0x41 0x58-0x5f + 0xc3
        if i + 1 < data.len() && data[i + 1] == 0xc3 {
            if (0x58..=0x5f).contains(&data[i]) {
                let reg_idx = (data[i] - 0x58) as usize;
                gadgets.push(Gadget {
                    offset: i,
                    arch: "x86-64",
                    bytes: vec![data[i], 0xc3],
                    asm: format!("pop {}; ret", regs[reg_idx]),
                    kind: "pop-ret",
                });
            }
        }
        //  0x41 0x58-0x5f 0xc3 (r8-r15)
        if i + 2 < data.len() && data[i] == 0x41 && data[i + 2] == 0xc3
            && (0x58..=0x5f).contains(&data[i + 1])
        {
            let ext = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
            let reg_idx = (data[i + 1] - 0x58) as usize;
            gadgets.push(Gadget {
                offset: i,
                arch: "x86-64",
                bytes: vec![0x41, data[i + 1], 0xc3],
                asm: format!("pop {}; ret", ext[reg_idx]),
                kind: "pop-ret-ext",
            });
        }
        //   `ret` only
        if data[i] == 0xc3 {
            gadgets.push(Gadget {
                offset: i,
                arch: "x86-64",
                bytes: vec![0xc3],
                asm: "ret".into(),
                kind: "ret",
            });
        }
        //   `jmp rsp` = ff e4,   `call rsp` = ff d4
        if i + 1 < data.len() && data[i] == 0xff {
            match data[i + 1] {
                0xe4 => gadgets.push(Gadget { offset: i, arch: "x86-64", bytes: vec![0xff, 0xe4], asm: "jmp rsp".into(), kind: "jmp-sp" }),
                0xd4 => gadgets.push(Gadget { offset: i, arch: "x86-64", bytes: vec![0xff, 0xd4], asm: "call rsp".into(), kind: "call-sp" }),
                _ => {}
            }
        }
    }

    //   dedupe + limit
    gadgets.sort_by_key(|g| g.offset);
    gadgets.truncate(max_gadget);
    gadgets
}

///  ARM64 gadgets —   `ret` = 0xd65f03c0,   `ldp x29,x30,[sp],#..; ret`.
pub fn find_rop_gadgets_arm64(data: &[u8], max_gadget: usize) -> Vec<Gadget> {
    let mut gadgets = Vec::new();
    //   ARM64 ret = 0xd65f03c0 little-endian = c0 03 5f d6
    let ret: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6];
    //   ARM64 `ldp x29, x30, [sp], #imm`   ret —  frame teardown
    let ldp_post: [u8; 4] = [0xfd, 0x7b, 0x44, 0xa8]; // ldp x29,x30,[sp],#N —   base

    for i in (0..data.len().saturating_sub(3)).step_by(4) {
        if data[i..i + 4] == ret {
            gadgets.push(Gadget {
                offset: i,
                arch: "ARM64",
                bytes: ret.to_vec(),
                asm: "ret".into(),
                kind: "ret",
            });
        }
        if i + 4 < data.len() && data[i..i + 4] == ldp_post {
            //   ldp x29,x30,[sp],#imm ; ret  —  stack pivot gadget
            if data[i + 4..i + 8] == ret {
                gadgets.push(Gadget {
                    offset: i,
                    arch: "ARM64",
                    bytes: [ldp_post.to_vec(), ret.to_vec()].concat(),
                    asm: "ldp x29, x30, [sp], #imm; ret".into(),
                    kind: "stack-pivot",
                });
            }
        }
    }

    gadgets.truncate(max_gadget);
    gadgets
}

///  gadgets —   max_gadget).
pub fn find_rop_gadgets(data: &[u8], arch: &str, max_gadget: usize) -> Vec<Gadget> {
    match arch {
        "x86" | "x86-64" => find_rop_gadgets_x86(data, max_gadget),
        "arm64" | "aarch64" | "ARM64" => find_rop_gadgets_arm64(data, max_gadget),
        _ => find_rop_gadgets_x86(data, max_gadget)
            .into_iter()
            .chain(find_rop_gadgets_arm64(data, max_gadget))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nop_sled_detected() {
        let mut data = vec![0x90; 32];
        data.extend_from_slice(&[0x31, 0xc0, 0x0f, 0x05]); // xor eax; syscall
        let hits = scan_shellcode(&data);
        assert!(hits.iter().any(|h| h.kind == "nop-sled-x86"));
    }

    #[test]
    fn syscall_detected() {
        let data = vec![0x0f, 0x05, 0x90, 0x90];
        let hits = scan_shellcode(&data);
        assert!(hits.iter().any(|h| h.kind == "syscall"));
    }

    #[test]
    fn x86_rop_gadgets() {
        // pop rdi; ret = 5f c3 ; pop rsi; ret = 5e c3 ; ret = c3
        let data = vec![0x5f, 0xc3, 0x5e, 0xc3, 0xc3, 0x90];
        let gadgets = find_rop_gadgets_x86(&data, 10);
        assert!(gadgets.iter().any(|g| g.asm == "pop rdi; ret"));
        assert!(gadgets.iter().any(|g| g.asm == "pop rsi; ret"));
    }

    #[test]
    fn arm64_ret_gadget() {
        // ret = c0 03 5f d6
        let data = vec![0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00, 0x00, 0x00];
        let gadgets = find_rop_gadgets_arm64(&data, 10);
        assert_eq!(gadgets.len(), 1);
        assert_eq!(gadgets[0].asm, "ret");
    }
}
