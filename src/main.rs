use std::io::{self, Write};

// الوحدات القديمة محفوظة خلف ميزة `legacy` — لا تُترجم افتراضياً.
#[cfg(feature = "legacy")]
mod cpu;
#[cfg(feature = "legacy")]
mod memory;

use iosdroid::re;
use iosdroid::re::algo;
use iosdroid::re::arch;
use iosdroid::re::cipher;
use iosdroid::re::decompile;
use iosdroid::re::firmware::FirmwareImage;
use iosdroid::re::hwsec;
use iosdroid::re::physvuln;
use iosdroid::re::shellcode;
use iosdroid::re::sidechannel;
#[cfg(feature = "emulate")]
use iosdroid::re::emulate::Emulator;
#[cfg(feature = "emulate")]
use iosdroid::re::mmio::{Gpio, MmioBus, Timer, Uart16550};
#[cfg(feature = "emulate")]
use unicorn_engine::unicorn_const::RegisterARM64;

const BANNER: &str = r#"
=== iosdroid RE Framework ===
الأوامر:
  analyze <file>              تحليل ملف ثنائي (ELF/Mach-O/PE)
  strings <file> [min_len]    استخراج النصوص + entropy لكل قسم
  disasm <file> <addr> <n>    تفكيك ARM64 من عنوان (hex) لعدد n تعليمة
  asm "<code>"                 تجميع ARM64 إلى hex
  emu <file> <base> [entry]   محاكاة firmware خام عبر Unicorn
  mmio <file> <base>           محاكاة مع أجهزة MMIO (UART/GPIO/Timer)
  decompile <file> partial     رفع جزئي: blocks + كشف تشفيرات (تختار عناوين)
  decompile <file> full <dir>  رفع كامل: توليد مشروع Rust في مجلد
  hw timing                    عرض هجوم timing attack (محاكاة)
  hw rsa <n> <e> <d>           فحص ضعوف مفتاح RSA
  hw power <v1,v2,...>         تحليل تتبع قدرة (side-channel)
  hw cpa                        هجوم CPA على AES S-box (محاكاةself-test)
  hw fault <hex>                حقن أخطاء على بيانات hex
  decrypt <file> [--key k]      فك تشفير auto (XOR/RC4/TEA/XTEA/AES) + --out
  hash <file>                   كل الـ hashes (CRC32/Adler32/FNV/DJB2/SHA256/MD5/Murmur)
  arch [regs|sysregs|vectors|features]   خريطة معالج ARM64
  shellcode <file>              كشف shellcode (NOP sled, syscall, decoder, execve)
  rop <file> [arch]             إيجاد ROP gadgets (x86/arm64)
  vuln <name>                   تقييم ثغرات فيزيائية + مخطط هجوم
  solve                       مثال z3: إيجاد a+b=42
  legacy                       (مع --features legacy) أوامر cpu/memory القديمة
  help                        هذه القائمة
  quit                        خروج
"#;

fn cmd_analyze(path: &str) {
    match re::binary::BinaryInfo::load(path) {
        Ok(info) => {
            println!("format:   {:?}", info.format);
            println!("arch:     {} ({}-bit)", info.arch, info.bits);
            println!("entry:    0x{:x}", info.entry);
            println!("base:     0x{:x}", info.image_base);
            println!("sections: {}", info.sections.len());
            for s in &info.sections {
                println!(
                    "  {:30} addr=0x{:010x} off=0x{:08x} size=0x{:x} entropy={:.2}",
                    s.name, s.addr, s.offset, s.size, s.entropy
                );
            }
            println!("imports:  {}", info.imports.len());
            for i in info.imports.iter().take(20) {
                println!("  {}", i);
            }
            println!("exports:  {}", info.exports.len());
            for e in info.exports.iter().take(20) {
                println!("  {}", e);
            }
            println!("strings:  {} (أول 30)", info.strings.len());
            for s in info.strings.iter().take(30) {
                println!("  0x{:08x}  {}", s.offset, s.text);
            }
        }
        Err(e) => println!("analyze error: {e}"),
    }
}

fn cmd_strings(path: &str, min_len: usize) {
    match std::fs::read(path) {
        Ok(data) => {
            let hits = re::scan::scan_strings(&data, min_len);
            println!("total strings: {}", hits.len());
            for h in hits.iter().take(200) {
                println!("0x{:08x}  {}", h.offset, h.text);
            }
        }
        Err(e) => println!("read error: {e}"),
    }
}

fn cmd_disasm(path: &str, addr_hex: &str, count: usize) {
    let addr = u64::from_str_radix(addr_hex.trim_start_matches("0x"), 16).unwrap_or(0);
    match std::fs::read(path) {
        Ok(data) => {
            let base = 0u64;
            let insns = re::disasm::disasm_arm64(&data, base, count);
            // نطبّع العنوان: نضيف addr-base لكل insn
            for (i, insn) in insns.iter().enumerate() {
                let pc = addr + (i as u64) * 4;
                let hex: String = insn.bytes.iter().map(|b| format!("{:02x}", b)).collect();
                println!("0x{:016x}:  {}  {}", pc, hex, insn.text);
            }
        }
        Err(e) => println!("read error: {e}"),
    }
}

#[cfg(feature = "asm")]
fn cmd_asm(code: &str) {
    match re::disasm::asm_arm64(code) {
        Ok(bytes) => {
            for b in &bytes {
                print!("{:02x} ", b);
            }
            println!();
        }
        Err(e) => println!("asm error: {e}"),
    }
}

#[cfg(feature = "emulate")]
fn load_and_map(path: &str, base: u64) -> Result<(FirmwareImage, Emulator), String> {
    let img = FirmwareImage::load(path, base).map_err(|e| e.to_string())?;
    let mut emu = Emulator::arm64()?;
    img.load_into(&mut emu)?;
    Ok((img, emu))
}

#[cfg(feature = "emulate")]
fn cmd_emu(path: &str, base: u64, entry: u64) {
    match load_and_map(path, base) {
        Ok((img, mut emu)) => {
            emu.enable_trace().ok();
            let ep = if entry != 0 { entry } else { img.entry.max(img.base) };
            println!("entry = 0x{ep:x}, base = 0x{:x}", img.base);
            emu.set_pc(ep).ok();
            // نضبط SP على أعلى الذاكرة المعيّنة
            let top = img.base + img.size() + 0x1000;
            emu.reg_write(RegisterARM64::SP, top).ok();
            match emu.run(ep, u64::MAX, 0, 1_000_000) {
                Ok(stats) => println!("stopped at 0x{:x} after {} insns (bp={})", stats.stopped_at, stats.instructions, stats.hit_breakpoint),
                Err(e) => println!("emu error: {e}"),
            }
        }
        Err(e) => println!("emu setup error: {e}"),
    }
}

#[cfg(feature = "emulate")]
fn cmd_mmio(path: &str, base: u64) {
    match load_and_map(path, base) {
        Ok((img, mut emu)) => {
            // بناء bus وتوصيل أجهزة نموذجية على عناوين شائعة.
            let mut bus = MmioBus::new();
            bus.map(0x0900_0000, 0x1000, Uart16550::new()); // UART نموذجية
            bus.map(0x0901_0000, 0x1000, Gpio::new("gpio0", 8));
            bus.map(0x0902_0000, 0x1000, Timer::new());
            let bus = std::sync::Arc::new(std::sync::Mutex::new(bus));
            if let Err(e) = emu.attach_mmio(std::sync::Arc::clone(&bus)) {
                println!("attach_mmio error: {e}");
                return;
            }
            println!("devices: {:?}", bus.lock().map(|b| b.device_names()).unwrap_or_default());
            let ep = if img.entry != 0 { img.entry } else { img.base };
            emu.set_pc(ep).ok();
            let top = img.base + img.size() + 0x1000;
            emu.reg_write(RegisterARM64::SP, top).ok();
            match emu.run(ep, u64::MAX, 0, 1_000_000) {
                Ok(stats) => {
                    println!("stopped at 0x{:x} after {} insns", stats.stopped_at, stats.instructions);
                    if let Ok(b) = bus.lock() {
                        println!("mmio accesses: {}", b.access_log.len());
                        for a in b.access_log.iter().take(20) {
                            println!("  {} 0x{:x} off=0x{:x} sz={} val=0x{:x}", if a.is_write { "W" } else { "R" }, a.addr, a.offset, a.size, a.value);
                        }
                    }
                }
                Err(e) => println!("emu error: {e}"),
            }
        }
        Err(e) => println!("mmio setup error: {e}"),
    }
}

fn cmd_decompile(path: &str, mode: &str, outdir: Option<&str>) {
    let info = match re::binary::BinaryInfo::load(path) {
        Ok(i) => i,
        Err(e) => {
            println!("load error: {e}");
            return;
        }
    };
    let base = if info.image_base != 0 { info.image_base } else { info.entry };

    match mode {
        "partial" => {
            let lift = decompile::lift_partial(&info.data, base);
            println!("{}", decompile::partial_summary(&lift));
            if lift.blocks.is_empty() {
                println!("ملاحظة: لم تُفكّك أي تعليمة ARM64 — الملف قد لا يكون ARM64 (x86/PE مثلاً) أو البيانات ليست كوداً.");
            }
            println!("\n--- pseudocode (أول 20 block) ---");
            for b in lift.blocks.iter().take(20) {
                println!("{}", b.rust_code);
            }
            // المستخدم يختار عناوينregions مشفرة لرفعها
            if !lift.crypto.is_empty() {
                println!("\nأدخل عناوين hex (مفصولة بمسافة) لرفع مناطق حولها، أو Enter للتخطي:");
                let mut line = String::new();
                io::stdin().read_line(&mut line).ok();
                for tok in line.split_whitespace() {
                    if let Ok(addr) = u64::from_str_radix(tok.trim_start_matches("0x"), 16) {
                        // نرفع 64 تعليمة حول العنوان المختار
                        let start = addr.saturating_sub(base) as usize;
                        let end = (start + 256).min(info.data.len());
                        if start < info.data.len() {
                            let sub = decompile::lift_partial(&info.data[start..end], addr);
                            for b in &sub.blocks {
                                println!("--- region @0x{:x} ---\n{}", b.start, b.rust_code);
                            }
                        }
                    }
                }
            }
        }
        "full" => {
            let dir = outdir.unwrap_or("./reconstructed");
            match decompile::lift_full(&info.data, base, dir, &info.strings) {
                Ok(res) => {
                    println!("full lift complete:");
                    println!("  out_dir: {}", res.out_dir);
                    println!("  functions: {}", res.functions);
                    println!("  files:");
                    for f in &res.files {
                        println!("    {}", f);
                    }
                }
                Err(e) => println!("lift_full error: {e}"),
            }
        }
        _ => println!("mode must be 'partial' or 'full'"),
    }
}

fn cmd_hw(args: &[&str]) {
    match args.first().copied() {
        Some("timing") => {
            let results = hwsec::demo_timing_attack();
            println!("=== timing attack demo ===");
            for (i, r) in results.iter().enumerate() {
                println!("pos {}: byte=0x{:02x} '{}' avg={}ns", i, r.byte, r.byte as char, r.avg_nanos);
            }
        }
        Some("rsa") if args.len() >= 4 => {
            let n = u64::from_str_radix(args[1].trim_start_matches("0x"), 16).unwrap_or(0);
            let e = u64::from_str_radix(args[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let d = u64::from_str_radix(args[3].trim_start_matches("0x"), 16).unwrap_or(0);
            let issues = hwsec::scan_rsa_weakness(n, e, d);
            if issues.is_empty() {
                println!("no obvious RSA weakness detected");
            } else {
                for i in &issues {
                    println!("[sev {}] {}", i.severity, i.issue);
                }
            }
        }
        Some("power") if args.len() >= 2 => {
            let vals: Vec<u64> = args[1]
                .split(',')
                .filter_map(|s| s.trim().parse().ok())
                .collect();
            let trace = hwsec::power_trace(&vals);
            print!("{}", hwsec::analyze_power_trace(&trace));
        }
        Some("cpa") => {
            let (true_key, recovered, corr) = sidechannel::cpa_selftest();
            println!("=== CPA attack on AES S-box (simulation) ===");
            println!("true key byte:    0x{:02x}", true_key);
            println!("recovered byte:   0x{:02x}", recovered);
            println!("max correlation:  {:.4}", corr);
            println!(
                "{}",
                if true_key == recovered { "SUCCESS — key recovered!" } else { "FAILED" }
            );
        }
        Some("fault") if args.len() >= 2 => {
            let data = match re::algo::hex_decode(args[1]) {
                Ok(d) => d,
                Err(e) => {
                    println!("hex decode error: {e}");
                    return;
                }
            };
            println!("=== fault injection on {} bytes ===", data.len());
            // bit-flip على كل byte
            let faults = sidechannel::fault_inject(&data, sidechannel::FaultModel::BitFlip { bit: 0 });
            println!("bit-flip faults: {} variants", faults.len());
            // glitch scan على نوافذ 4-byte
            let glitches = sidechannel::glitch_scan(&data, 4.min(data.len()));
            println!("glitch windows (4B): {} variants", glitches.len());
            // stuck-at على bit 7
            let stuck = sidechannel::fault_inject(&data, sidechannel::FaultModel::StuckAt { bit: 7, value: true });
            println!("stuck-at-1 faults: {} variants", stuck.len());
        }
        _ => println!("hw commands: timing | rsa <n> <e> <d> | power <v1,v2,...> | cpa | fault <hex>"),
    }
}

fn cmd_hash(path: &str) {
    match std::fs::read(path) {
        Ok(data) => {
            let (h1, h2) = algo::murmur3_x64_128(&data, 0);
            println!("file: {} ({} bytes)", path, data.len());
            println!("crc32:      {:08x}", algo::crc32(&data));
            println!("adler32:    {:08x}", algo::adler32(&data));
            println!("fnv1a64:    {:016x}", algo::fnv1a64(&data));
            println!("djb2:       {:016x}", algo::djb2(&data));
            println!("murmur3:    {:016x}{:016x}", h1, h2);
            println!("sha256:     {}", algo::sha256_hex(&data));
            println!("md5:        {}", algo::hex_encode(&algo::md5(&data)));
        }
        Err(e) => println!("read error: {e}"),
    }
}

fn cmd_decrypt(path: &str, args: &[&str]) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            println!("read error: {e}");
            return;
        }
    };
    //   --key hex  --out file
    let mut key_hex: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--key" if i + 1 < args.len() => {
                key_hex = Some(args[i + 1].to_string());
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(args[i + 1].to_string());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let key_bytes = key_hex.as_deref().and_then(|k| algo::hex_decode(k).ok());
    let rc4_keys: Vec<&[u8]> = vec![b"password", b"iosdroid", b"key", b"1234"];
    let candidates = cipher::decrypt_attempts(&data, &rc4_keys, key_bytes.as_deref(), key_bytes.as_deref());

    if candidates.is_empty() {
        println!("no decryption candidate scored above threshold");
        //   XOR single   score
        if let Some((k, _, score)) = cipher::xor_brute_single(&data, data.len().min(4096)) {
            println!("best XOR-single guess: key=0x{:02x} score={:.2}", k, score);
        }
        return;
    }

    let best = &candidates[0];
    println!("best candidate: {} key={} score={:.3}", best.method, best.key, best.score);
    for c in &candidates {
        println!("  {} key={} score={:.3}", c.method, c.key, c.score);
    }
    //   :   plaintext   (  4KB)
    let preview = String::from_utf8_lossy(&best.plaintext[..best.plaintext.len().min(512)]);
    println!("--- preview ---\n{}", preview.lines().take(10).collect::<Vec<_>>().join("\n"));

    if let Some(out) = out_path {
        match std::fs::write(&out, &best.plaintext) {
            Ok(_) => println!("written: {}", out),
            Err(e) => println!("write error: {e}"),
        }
    }
}

fn cmd_arch(sub: Option<&str>) {
    match sub.unwrap_or("regs") {
        "regs" => {
            println!("=== ARM64 general registers ===");
            for r in arch::general_registers() {
                println!("  {:6}  {}", r.name, r.role);
            }
        }
        "sysregs" => {
            println!("=== ARM64 system registers ===");
            for r in arch::sysreg_table() {
                println!("  {:14} {:15} min={}  {}", r.name, r.encoding, r.min_el.name(), r.role);
            }
        }
        "vectors" => {
            println!("=== ARM64 exception vectors (VBAR + offset) ===");
            for (off, name, desc) in arch::exception_vectors() {
                println!("  +0x{:03x}  {:16} {}", off, name, desc);
            }
        }
        "features" => {
            println!("=== ARM64 features ===");
            for (name, desc) in arch::feature_table() {
                println!("  {:8} {}", name, desc);
            }
            println!("\n=== PSTATE flags ===");
            for (name, desc) in arch::pstate_flags() {
                println!("  {:8} {}", name, desc);
            }
        }
        _ => println!("arch subcommands: regs | sysregs | vectors | features"),
    }
}

fn cmd_shellcode(path: &str) {
    match std::fs::read(path) {
        Ok(data) => {
            let hits = shellcode::scan_shellcode(&data);
            if hits.is_empty() {
                println!("no shellcode indicators found");
            } else {
                println!("=== shellcode scan: {} hits ===", hits.len());
                for h in &hits {
                    println!("  0x{:08x}  {:20} conf={:.2}  {}", h.offset, h.kind, h.confidence, h.detail);
                }
            }
        }
        Err(e) => println!("read error: {e}"),
    }
}

fn cmd_rop(path: &str, arch_arg: Option<&str>) {
    match std::fs::read(path) {
        Ok(data) => {
            let arch = arch_arg.unwrap_or("auto");
            let gadgets = shellcode::find_rop_gadgets(&data, arch, 50);
            if gadgets.is_empty() {
                println!("no ROP gadgets found");
            } else {
                println!("=== ROP gadgets: {} found (arch={}) ===", gadgets.len(), arch);
                for g in &gadgets {
                    let hex: String = g.bytes.iter().map(|b| format!("{:02x}", b)).collect();
                    println!("  0x{:08x}  {:6}  {:20}  {}", g.offset, g.arch, hex, g.asm);
                }
            }
        }
        Err(e) => println!("read error: {e}"),
    }
}

fn cmd_vuln(name: &str) {
    println!("=== hardware vulnerability assessment: {} ===", name);
    let assessment = physvuln::quick_assess(name);
    println!("risk score: {}/100", assessment.risk_score);
    println!("\nvulnerabilities:");
    for v in &assessment.vulnerabilities {
        println!("  [sev {}] {} ({})", v.severity, v.description, v.vector.name());
        println!("    mitigation: {}", v.mitigation);
    }
    println!("\nattack plan (priority order):");
    for step in physvuln::plan_attack(&assessment) {
        println!(
            "  {}. {} — {} (tools: {}, time: {}, p={:.0}%)",
            step.step_number,
            step.vector.name(),
            step.description,
            step.tools_needed.join(", "),
            step.estimated_time,
            step.success_probability * 100.0
        );
    }
    println!("\nall attack vectors:");
    for v in physvuln::all_attack_vectors() {
        println!("  {:22} difficulty={}/10 cost=${}  {}", v.name(), v.difficulty(), v.cost_usd(), v.description());
    }
}

#[cfg(feature = "symbolic")]
fn cmd_solve() {
    match re::symbolic::solve_sum(42) {
        Some((a, b)) => println!("z3: a={} b={} (a+b=42)", a, b),
        None => println!("z3: no solution"),
    }
}

fn print_help() {
    print!("{BANNER}");
}

#[cfg(feature = "legacy")]
fn legacy_dispatch(cmd: &str) {
    match cmd {
        "cpu" => cpu::lain(),
        "memory" => iosdroid::memory::ios(),
        _ => println!("legacy command unknown"),
    }
}

pub fn main() {
    print_help();
    let stdin = io::stdin();
    loop {
        print!("iosdroid> ");
        io::stdout().flush().unwrap();
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                println!("read error: {e}");
                break;
            }
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "quit" | "exit" | "q" => break,
            "help" | "?" => print_help(),
            "analyze" if parts.len() >= 2 => cmd_analyze(parts[1]),
            "strings" if parts.len() >= 2 => {
                let min = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(6);
                cmd_strings(parts[1], min);
            }
            "disasm" if parts.len() >= 4 => {
                let n = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
                cmd_disasm(parts[1], parts[2], n);
            }
            #[cfg(feature = "asm")]
            "asm" if parts.len() >= 2 => {
                let code = parts[1..].join(" ");
                cmd_asm(&code);
            }
            #[cfg(feature = "emulate")]
            "emu" if parts.len() >= 3 => {
                let base = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
                let entry = parts.get(3).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                cmd_emu(parts[1], base, entry);
            }
            #[cfg(feature = "emulate")]
            "mmio" if parts.len() >= 3 => {
                let base = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
                cmd_mmio(parts[1], base);
            }
            "decompile" if parts.len() >= 3 => {
                let outdir = parts.get(3).copied();
                cmd_decompile(parts[1], parts[2], outdir);
            }
            "hw" if parts.len() >= 2 => cmd_hw(&parts[1..]),
            "hash" if parts.len() >= 2 => cmd_hash(parts[1]),
            "decrypt" if parts.len() >= 2 => cmd_decrypt(parts[1], &parts[2..]),
            "arch" => cmd_arch(parts.get(1).copied()),
            "shellcode" if parts.len() >= 2 => cmd_shellcode(parts[1]),
            "rop" if parts.len() >= 2 => cmd_rop(parts[1], parts.get(2).copied()),
            "vuln" if parts.len() >= 2 => cmd_vuln(parts[1]),
            #[cfg(feature = "symbolic")]
            "solve" => cmd_solve(),
            #[cfg(feature = "legacy")]
            "cpu" | "memory" => legacy_dispatch(parts[0]),
            _ => println!("unknown command — اكتب help"),
        }
    }
}
