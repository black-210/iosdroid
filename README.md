# مشروع `iosdroid`

مشروع مكتوب بلغة **Rust** يهدف إلى بناء نواة محاكاة وإقلاع لنظام **iOS (ARM64)** على أجهزة **Android بدون روت** عبر تطبيق، مع أدوات مدمجة للهندسة العكسية البيضاء وتحليل الملفات التنفيذية.

---

## هيكلية المشروع

| الملف | الوصف |
| :--- | :--- |
| `Cargo.toml` | يحتوي على إعدادات المشروع والمكتبات المعتمدة (`unicorn-engine`, `goblin`, `yaxpeax-arm`, `yaxpeax-arch`, `ounce-core`). |
| `src/lib.rs` | نقطة تعريف المكتبة الأساسية، وتصدّر الوحدات: `cpu` و `memory` و `mmio`. |
| `src/main.rs` | نقطة التشغيل الرئيسية لأداة التحليل والهندسة العكسية عبر سطر الأوامر. |
| `src/cpu.rs` | يحتوي على محاكي المعالج `CpuEmulator` (ARM64) ودالة `analyze_binary` لتحليل الملفات التنفيذية. |
| `src/memory.rs` | وحدة مخصصة لإدارة الذاكرة الافتراضية وتوزيع مقاطع النظام (قيد التطوير). |
| `src/mmio.rs` | وحدة مخصصة لمحاكاة العتاد والطرفيات عبر Memory-Mapped I/O (قيد التطوير). |

---

## المميزات الحالية

1. **تحليل الملفات التنفيذية (`analyze_binary` في `src/cpu.rs`)**:
   * مبنية على مكتبة **`goblin`**.
   * تتعرف تلقائياً على صيغ الملفات:
     * **Mach-O** (ملفات وتطبيقات ونواة iOS / macOS).
     * **ELF** (ملفات Android / Linux) مع عرض نقطة البداية وعدد الأقسام.
     * **PE** (ملفات Windows) مع عرض نقطة البداية.

2. **محاكاة معالج ARM64 والهندسة العكسية (`CpuEmulator` في `src/cpu.rs`)**:
   * مبنية على محرك **`unicorn-engine`**.
   * `new_arm64()`: إنشاء بيئة معالج ARM64 (Little Endian).
   * `run_code()`: حجز مساحة في الذاكرة (`mem_map`)، كتابة الكود (`mem_write`)، تشغيله (`emu_start`)، وقراءة السجلات مثل `X0` (`reg_read`).
   * **تتبع التعليمات (Code Hook)**: طباعة عنوان كل تعليمة يتم تنفيذها لحظياً (`[TRACE]`) لتسهيل الهندسة العكسية وتتبع الإقلاع.

3. **دعم فك تشفير تعليمات ARM64 (Pure Rust)**:
   * تم تضمين **`yaxpeax-arm`** و **`yaxpeax-arch`** في `Cargo.toml` لتوفير مفكك تعليمات ARM64 خالص بلغة Rust بدون الحاجة لاعتماديات C.

---

## المميزات المستقبلية (خارطة الطريق)

1. **إدارة الذاكرة (`src/memory.rs`)**:
   * بناء خريطة ذاكرة متكاملة لتحميل مقاطع `Mach-O` (مثل `__TEXT` و `__DATA`) في العناوين الصحيحة.
   * إدارة المكدس (Stack) والـ Heap وصلاحيات الصفحات (قراءة / كتابة / تنفيذ).

2. **محاكاة العتاد والطرفيات (`src/mmio.rs`)**:
   * محاكاة عناوين الـ MMIO الخاصة بأجهزة Apple (مثل UART للطباعة، المؤقتات Timers، ووحدة المقاطعات AIC).
   * اعتراض عمليات القراءة والكتابة على عناوين العتاد وتوجيهها برمجياً.

3. **تحليل وفك تشفير التعليمات في `src/cpu.rs`**:
   * ربط `yaxpeax-arm` بدالة تفكيك (Disassembler) لطباعة التعليمات بصيغة Assembly مقروءة أثناء التحليل.

4. **التكامل مع Android بدون روت (JNI)**:
   * تصدير نواة `iosdroid` كمكتبة `.so` عبر `cargo-ndk` لهدف `aarch64-linux-android`.
   * ربطها بتطبيق Android عبر **JNI** لعرض مخرجات الإقلاع والشاشة بدون الحاجة لصلاحيات Root.

5. **دعم إقلاع نواة iOS (XNU / Bootloader)**:
   * التعامل مع نداءات النظام (Syscalls / Traps) وتهيئة بيئة التشغيل الأولية للنظام.

---

# إطار عمل الهندسة العكسية `src/re/` (الجديد)

> **ملاحظة صدق تقني:** وحدات الرفع (decompile) تنتج *pseudocode* على مستوى
> basic-blocks وليست decompiler تجارياً بمستوى Ghidra/IDA — البنية مصممة
> للتوسع التدريجي نحو ذلك الهدف.

## البنية

```
src/re/
├── mod.rs        — Framework facade موحد
├── binary.rs     — تحليل ELF / Mach-O / PE / Archive (goblin)
├── scan.rs       — entropy, strings (ASCII/UTF-16), pattern search
├── disasm.rs     — تفكيك ARM64 (yaxpeax-arm) + تجميع (keystone، ميزة asm)
├── decompile.rs  — رفع asm → Rust بصيغتين: partial / full
├── emulate.rs    — محاكاة Unicorn: tracing, breakpoints, MMIO hooks
├── mmio.rs       — ناقل عتاد MMIO + أجهزة (UART16550, GPIO, Timer, Raw)
├── firmware.rs   — تحميل raw / Intel HEX / ELF PT_LOAD
├── hwsec.rs      — أمن العتاد: power analysis, timing attack, fault injection, RSA scan
├── algo.rs       — محرك خوارزميات: CRC32/Adler32/FNV/DJB2/Murmur3, SHA-256, MD5, Base64, Hex, Boyer-Moore
├── cipher.rs     — فك تشفير: XOR brute-force, RC4, TEA/XTEA, AES-128-ECB + auto pipeline
├── sidechannel.rs— هجمات فيزيائية: CPA على AES S-box, fault injection, glitch scan, secure boot
├── shellcode.rs  — كشف shellcode (NOP sled/syscall/decoder/execve) + ROP gadgets (x86/ARM64)
├── physvuln.rs   — تقييم ثغرات فيزيائية + مخطط هجمات مرتّب (voltage/clock/EM/laser/debug/rowhammer)
├── arch.rs       — خريطة معالج ARM64: سجلات, system registers, exception vectors, ميزات
├── symbolic.rs   — مساعدات Z3 (ميزة symbolic)
└── report.rs     — تقارير نصية/JSON موحدة
```

الوحدات القديمة `src/cpu.rs`, `src/memory.rs`, `src/mmio.rs` **محفوظة كما
هي** خلف ميزة `legacy` في `Cargo.toml` (لا تُترجم افتراضياً).

## البناء والتشغيل

```bash
cargo build                 # الافتراضي: تحليل + تفكيك + محاكاة ARM64 + MMIO + رفع
cargo build --no-default-features   # بدون محاكاة (أخف)
cargo build --features asm          # تجميع ARM64 عبر Keystone
cargo build --features symbolic     # Z3 — يتطلب m4+GMP على Windows
cargo build --features legacy       # الوحدات القديمة (مرجع فقط)
cargo run                          # REPL تفاعلي
```

### متطلبات Windows/MSYS2

- **LLVM/Clang** في `C:\Program Files\LLVM` (يستخدمه bindgen).
- `.cargo/config.toml` يضبط `BINDGEN_EXTRA_CLANG_ARGS` و
  `CMAKE_BUILD_PARALLEL_LEVEL=1` تلقائياً.
- `vendor/unicorn-engine-sys` معدّل محلياً (static-only + copy بدل symlink
  + MinSizeRel) عبر `[patch.crates-io]` — ضروري لأن بناء DLL يفشل على
  MinGW وإنشاء symlinks يتطلب صلاحيات.
- `z3` يحتاج `m4` من MSYS2 (`pacman -S m4`).

## أوامر الـ CLI

| الأمر | الوصف |
|---|---|
| `analyze <file>` | تحليل ELF/Mach-O/PE: أقسام، entropy، imports/exports، strings |
| `strings <file> [min]` | استخراج النصوص ASCII/UTF-16 |
| `disasm <file> <addr> <n>` | تفكيك ARM64 من عنوان لعدد n تعليمة |
| `asm "<code>"` | تجميع ARM64 → hex (يتطلب `--features asm`) |
| `decompile <file> partial` | رفع جزئي: basic blocks + **كشف التشفيرات** (AES/SHA/TEA/ChaCha…) — يعرضها وتختار عناوين لرفعها |
| `decompile <file> full <dir>` | رفع كامل: يولّد مشروع Rust في `<dir>` يعيد بناء الملف |
| `emu <file> <base> [entry]` | محاكاة firmware عبر Unicorn مع trace |
| `mmio <file> <base>` | محاكاة مع ناقل MMIO (UART/GPIO/Timer على عناوين نموذجية) |
| `hw timing` | عرض هجوم timing attack |
| `hw rsa <n> <e> <d>` | فحص ضعوف مفتاح RSA |
| `hw power <v1,v2,...>` | تحليل تتبع قدرة — Hamming weight/distance، periodicity |
| `hw cpa` | هجوم CPA على AES S-box — self-test يسترجع المفتاح من power traces |
| `hw fault <hex>` | حقن أخطاء: bit-flip / glitch scan / stuck-at على بيانات |
| `decrypt <file> [--key k] [--out f]` | فك تشفير auto: XOR/RC4/TEA/XTEA/AES + كتابة الناتج |
| `hash <file>` | كل الـ hashes: CRC32/Adler32/FNV1a/DJB2/Murmur3/SHA-256/MD5 |
| `arch [regs\|sysregs\|vectors\|features]` | خريطة معالج ARM64 |
| `shellcode <file>` | كشف shellcode: NOP sled, syscall, decoder stub, execve pattern |
| `rop <file> [arch]` | إيجاد ROP gadgets (x86-64 / ARM64) |
| `vuln <name>` | تقييم ثغرات العتاد + مخطط هجوم مرتب بالأولوية |
| `solve` | مثال Z3 (يتطلب `--features symbolic`) |
| `help` / `quit` | مساعدة / خروج |

## رفع asm → Rust (`decompile`)

### Partial
1. تفكيك الملف إلى basic blocks (تنتهي عند `b/bl/ret/cbz/…`).
2. كشف تلقائي لثوابت التشفير المعروفة (K-table تبع SHA-256، sigma تبع
   ChaCha20، delta تبع TEA/XTEA، بايتات AES S-box…).
3. عرض الـ blocks كـ pseudocode Rust (`x0 = x1 + x2;`، `MEM[..] = ..;`…).
4. المستخدم يدخل عناوين hex فيُرفعّ المنطقة حولها فقط.

### Full
يختار المستخدم مجلداً — يُولَّد مشروع Rust مستقل:
- `src/functions.rs` — كل block كدالة `func_<addr>` مع `Regs`/`Mem`
- `src/data.rs` — الـ strings المستخرجة كـ `STRINGS`
- `src/crypto.rs` — كل علامات التشفير كـ `CRYPTO_HITS`
- `Cargo.toml` + `src/main.rs` — مشروع قابل للـ `cargo build`

**الحدود الحالية:** الرفع pseudocode تعليمي وليس decompilation دقيق —
لا يتتبع الـ stack frames أو يستنتج الأنواع. التطوير المستقبلي:
data-flow analysis عبر petgraph، SSA reconstruction، ثم type inference.

## MMIO / Hardware Framework

```rust
use iosdroid::re::mmio::{MmioBus, Uart16550, Gpio, Timer};

let mut bus = MmioBus::new();
bus.map(0x0900_0000, 0x1000, Uart16550::new());
bus.map(0x0901_0000, 0x1000, Gpio::new("gpio0", 8));
bus.map(0x0902_0000, 0x1000, Timer::new());

let bus = Arc::new(Mutex::new(bus));
emu.attach_mmio(bus)?;   // mapped shadow + read/write hooks تلقائياً
```

- `MmioDevice` trait: `read(offset,size)` / `write(offset,size,value)`
- `RawDevice`: سجلات خام لأي عتاد مخصص
- `Uart16550`: RBR/THR/LSR/MSR/IIR/DLL/DLM + `tx_log`/`rx_queue`
- `Gpio`: direction + data registers حتى 32 رجل
- `Timer`: LOAD/VALUE/CONTROL/INTCLR بنمط SysTick
- `access_log`: سجل كل وصول (لتحليل أمني)

## Hardware Security (`hwsec`)

- **Power Analysis:** Hamming Weight/Distance، توليد power traces،
  كشف periodicity، top-sample ranking
- **Timing Attack:** `timing_attack_byte` عامة + demo كامل
- **Fault Injection:** `FaultKind` (BitFlip/MemBitFlip/Glitch/RegOverwrite)
  + `generate_fault_schedule` — جاهز للربط مع hooks المحاكي
- **RSA scan:** كشف e صغير، n زوجي، n مربع كامل (p≈q)
- `analyze_hardware_security` — تقرير موحد trace + RSA

## استخدام كمكتبة (Library API)

المشروع يُبنى كمكتبة `rlib` + `cdylib` + `staticlib` — استخدمه من أي مشروع Rust:

```rust
use iosdroid::prelude::*;

// 1) تحليل ثنائي
let info = BinaryInfo::load("firmware.bin")?;

// 2) hashes + decrypt
let data = std::fs::read("secret.bin")?;
println!("sha256: {}", algo::sha256_hex(&data));
let cands = decrypt_attempts(&data, &[b"password"], None, None);
if let Some(best) = cands.first() {
    std::fs::write("out.bin", &best.plaintext)?;
}

// 3) ARM64 map + sysregs
for r in sysreg_table() { println!("{}: {}", r.name, r.role); }

// 4) CPA side-channel attack
let (true_key, recovered, corr) = cpa_selftest();
assert_eq!(true_key, recovered);

// 5) shellcode + ROP scan
let hits = scan_shellcode(&data);
let gadgets = find_rop_gadgets(&data, "arm64", 100);

// 6) hardware vuln assessment + attack plan
let a = quick_assess("my-device");
for step in plan_attack(&a) { println!("{}: {}", step.step_number, step.vector.name()); }
```

## محرك الخوارزميات (`algo`)

| الدالة | الخوارزمية |
|---|---|
| `crc32` / `adler32` | checksums قياسية (CRC-32 IEEE, Adler-32) |
| `fnv1a64` / `djb2` / `murmur3_x64_128` | non-crypto hashes |
| `sha256` / `sha256_hex` | SHA-256 (verified vs FIPS vectors) |
| `md5` | MD5 (RFC 1321) |
| `base64_encode/decode` | Base64 |
| `hex_encode/decode` | Hex |
| `boyer_moore` | pattern search سريع |

## محرك فك التشفير (`cipher`)

| الدالة | الخوارزمية |
|---|---|
| `xor` / `xor_brute_single` / `xor_brute_multi` | XOR + brute-force أحادي/متعدد البايت + known-plaintext |
| `rc4` | RC4 stream cipher (RFC 6229 verified) |
| `tea_decrypt` | TEA / XTEA (16-byte key) |
| `aes128_ecb_decrypt` | AES-128-ECB — pure Rust، GF(2^8) sbox مولّد runtime (FIPS-197 verified) |
| `decrypt_attempts` | pipeline تلقائي: يجرّب كل الطرق ويرتّب بالـ score |
| `decrypt_file_auto` | فك تشفير ملف كامل |

## هجمات القنوات الجانبية الفيزيائية (`sidechannel` + `physvuln`)

- **CPA/DPA:** `cpa_attack_aes_sbox_byte` — Correlation Power Analysis على
  أول جولة AES S-box، `cpa_selftest` يسترجع المفتاح من traces محاكاة.
- **Power models:** Hamming Weight / Hamming Distance / Transition Count.
- **Fault injection:** `FaultModel` (BitFlip/StuckAt/ByteSet/GlitchWindow/
  ByteCorrupt) + `fault_inject` + `glitch_scan`.
- **Secure boot:** `SecureBootState::verify_boot` — rollback counter,
  signature, debug lock.
- **Attack vectors:** 11 متجه (voltage/clock/EM/laser glitch, power/EM/timing
  analysis, debug port, secure-boot bypass, rowhammer, cold boot) مع
  difficulty/cost/probability — `plan_attack` يرتّبها كـ attack tree.

## كشف الشيفرة الخبيثة (`shellcode`)

- NOP sleds (x86 `0x90` + ARM64 `NOP`), `syscall`/`int`, decoder stubs
  (xor+rotate+add loops), execve signature, high-entropy regions.
- **ROP gadgets:** `find_rop_gadgets` — x86 (`pop rXX; ret`, `jmp rsp`)
  وARM64 (`ret`, `ldp x29,x30,[sp],#imm; ret` stack pivot).

## خريطة المعالج (`arch`)

- 34 سجلاً (X0–X30/SP/PC/NZCV) مع الأدوار.
- 24 system register (SCTLR/TTBR/VBAR/ESR/SCR/SDER32…) مع min EL.
- 16 exception vector + PSTATE flags + feature table (AES/SHA/PAC/BTI/MTE…).

## خارطة طريق نحو منافسة Ghidra

- [x] تحليل ثنائي متعدد الصيغ + entropy + strings
- [x] تفكيك ARM64 + رفع إلى Rust (pseudocode)
- [x] محاكاة Unicorn + MMIO bus + أجهزة جاهزة
- [x] Side-channel / fault injection toolkit
- [ ] ربط fault schedule فعلياً بـ emulator hooks
- [ ] Data-flow graph (petgraph) + call graph recovery
- [ ] SSA + type inference في الرفع
- [ ] P-code عبر sleigh (يتطلب إصلاح sleigh-sys على Windows أو WSL)
- [ ] YARA-like rule engine
- [ ] تقرير HTML تفاعلي
- [ ] تصدير Android عبر JNI (`cargo-ndk` → `.so`)

---

## ملاحظة استخدام

أدوات الهجوم الموصوفة (timing/power/fault injection) لأغراض تحليل الأمان
والدفاع — استخدامها على أنظمة بدون تصريح غير قانوني.
