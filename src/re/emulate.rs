//! محرك المحاكاة المبني على `unicorn-engine`.
//!
//! يدعم:
//! - تحميل وكتابةRegions في الذاكرة
//! - تتبع تنفيذ التعليمات (code trace)
//! - نقاط توقف (breakpoints)
//! - ربط أجهزة MMIO عبر [`crate::re::mmio::MmioBus`]
//! - قراءة/كتابة المسجلات العامة

use std::sync::{Arc, Mutex};

use unicorn_engine::unicorn_const::{Arch, HookType, MemType, Mode, Prot, RegisterARM64};
use unicorn_engine::{Unicorn, UcHookId};

use crate::re::mmio::MmioBus;

/// قيد تنفيذ واحد في التتبع.
#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub pc: u64,
    pub size: u32,
}

/// إحصائيات تشغيل واحد.
#[derive(Debug, Default, Clone)]
pub struct RunStats {
    /// عدد التعليمات المنفذة.
    pub instructions: u64,
    /// هل توقفنا بسبب breakpoint؟
    pub hit_breakpoint: bool,
    /// عنوان التوقف.
    pub stopped_at: u64,
}

/// محاكي unicorn مُغلّف بواجهة آمنة نسبيًا.
pub struct Emulator {
    uc: Unicorn<'static, ()>,
    bus: Option<Arc<Mutex<MmioBus>>>,
    trace: Option<Arc<Mutex<Vec<TraceEntry>>>>,
    breakpoints: Arc<Mutex<Vec<u64>>>,
    _hooks: Vec<UcHookId>,
}

impl Emulator {
    /// إنشاء محاكي جديد بمعمارية ووضع محددين.
    pub fn new(arch: Arch, mode: Mode) -> Result<Self, String> {
        let uc = Unicorn::new(arch, mode).map_err(|e| format!("unicorn init: {e}"))?;
        Ok(Self {
            uc,
            bus: None,
            trace: None,
            breakpoints: Arc::new(Mutex::new(Vec::new())),
            _hooks: Vec::new(),
        })
    }

    /// محاكي ARM64 Little-Endian جاهز لـ iOS binaries.
    pub fn arm64() -> Result<Self, String> {
        Self::new(Arch::ARM64, Mode::LITTLE_ENDIAN)
    }

    // ---------- ذاكرة ----------

    /// تعيين منطقة ذاكرة.
    /// `perms` تُبنى من `Prot::READ | Prot::WRITE | Prot::EXEC`.
    pub fn mem_map(&mut self, addr: u64, size: u64, perms: Prot) -> Result<(), String> {
        // unicorn يتطلب حجماً_page aligned؛ نُقرّب للأعلى.
        let aligned = (size + 0xfff) & !0xfff;
        self.uc
            .mem_map(addr, aligned, perms)
            .map_err(|e| format!("mem_map 0x{addr:x}: {e}"))
    }

    /// كتابة بايتات في الذاكرة.
    pub fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        self.uc
            .mem_write(addr, data)
            .map_err(|e| format!("mem_write 0x{addr:x}: {e}"))
    }

    /// قراءة بايتات من الذاكرة.
    pub fn mem_read(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; size];
        self.uc
            .mem_read(addr, &mut buf)
            .map_err(|e| format!("mem_read 0x{addr:x}: {e}"))?;
        Ok(buf)
    }

    // ---------- مسجلات ARM64 ----------

    pub fn reg_write(&mut self, reg: RegisterARM64, value: u64) -> Result<(), String> {
        self.uc
            .reg_write(reg, value)
            .map_err(|e| format!("reg_write: {e}"))
    }

    pub fn reg_read(&mut self, reg: RegisterARM64) -> Result<u64, String> {
        self.uc
            .reg_read(reg)
            .map_err(|e| format!("reg_read: {e}"))
    }

    /// ضبط PC.
    pub fn set_pc(&mut self, pc: u64) -> Result<(), String> {
        self.reg_write(RegisterARM64::PC, pc)
    }

    /// قراءة PC.
    pub fn pc(&mut self) -> Result<u64, String> {
        self.reg_read(RegisterARM64::PC)
    }

    // ---------- تتبع ونقاط توقف ----------

    /// تفعيل تتبع كل تعليمة (بطيء — للتصحيح).
    pub fn enable_trace(&mut self) -> Result<(), String> {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let bps = Arc::clone(&self.breakpoints);
        let trace_cb = Arc::clone(&trace);

        let hook = self
            .uc
            .add_code_hook(1, 0, move |uc, addr, size| {
                if let Ok(mut t) = trace_cb.lock() {
                    t.push(TraceEntry { pc: addr, size });
                }
                if let Ok(bps) = bps.lock() {
                    if bps.contains(&addr) {
                        // إيقاف التنفيذ عند breakpoint (يتوقف بعد نهاية الـ block الحالي)
                        let _ = uc.emu_stop();
                    }
                }
            })
            .map_err(|e| format!("add_code_hook: {e}"))?;

        self.trace = Some(trace);
        self._hooks.push(hook);
        Ok(())
    }

    /// إضافة breakpoint على عنوان.
    pub fn add_breakpoint(&mut self, addr: u64) {
        if let Ok(mut b) = self.breakpoints.lock() {
            if !b.contains(&addr) {
                b.push(addr);
            }
        }
    }

    /// سحب آخر entries من التتبع.
    pub fn take_trace(&mut self, max: usize) -> Vec<TraceEntry> {
        if let Some(t) = &self.trace {
            if let Ok(mut guard) = t.lock() {
                let n = guard.len().min(max);
                let keep = guard.len() - n;
                return guard.split_off(keep);
            }
        }
        Vec::new()
    }

    // ---------- MMIO ----------

    /// ربط ناقل MMIO بالمحاكي.
    /// كل region في الـ bus يتم تعيينه كذاكرة mapped، و hooks تُغذّي القراءات
    /// من الجهاز وتلتقط الكتابات.
    pub fn attach_mmio(&mut self, bus: Arc<Mutex<MmioBus>>) -> Result<(), String> {
        // 1) عيّن كل region كصفحة ذاكرة حتى لا يحدث unmapped fault.
        {
            let guard = bus.lock().map_err(|_| "bus lock poisoned".to_string())?;
            for region in guard.regions() {
                let aligned_base = region.base & !0xfff;
                let aligned_size = ((region.base + region.size) - aligned_base + 0xfff) & !0xfff;
                // تجاهل الأخطاء إذا كانت المنطقة معيّنة مسبقاً.
                let _ = self.uc.mem_map(aligned_base, aligned_size, Prot::READ | Prot::WRITE);
            }
        }

        self.bus = Some(Arc::clone(&bus));

        // 2) hook للقراءة: نحدّث الذاكرة الخفية بالقيمة الحالية من الجهاز.
        //    (MEM_READ hook يُستدعى قبل إتمام القراءة، لذا mem_write هنا
        //    يضمن أن الـ CPU يقرأ القيمة الطازجة.)
        let bus_r = Arc::clone(&bus);
        let read_hook = self
            .uc
            .add_mem_hook(HookType::MEM_READ, 1, 0, move |uc, _ty: MemType, addr, size, _value| {
                if let Ok(mut guard) = bus_r.lock() {
                    if let Some((val, _)) = guard.read_with_size(addr, size as u32) {
                        let bytes = val.to_le_bytes();
                        let _ = uc.mem_write(addr, &bytes[..size]);
                    }
                }
                false
            })
            .map_err(|e| format!("add_mem_read_hook: {e}"))?;

        // 3) hook للكتابة: وجّه القيمة للجهاز (الكتابة للذاكرة الخفية غير مؤذية).
        let bus_w = Arc::clone(&bus);
        let write_hook = self
            .uc
            .add_mem_hook(HookType::MEM_WRITE, 1, 0, move |_uc, _ty: MemType, addr, size, value| {
                if let Ok(mut guard) = bus_w.lock() {
                    guard.write_sized(addr, size as u32, value as u64);
                }
                false
            })
            .map_err(|e| format!("add_mem_write_hook: {e}"))?;

        self._hooks.push(read_hook);
        self._hooks.push(write_hook);
        Ok(())
    }

    // ---------- تشغيل ----------

    /// تشغيل المحاكي من `begin` حتى `until` (أو عدد `count` تعليمة).
    /// `timeout_us` بالميكروثانية (0 = بلا مهلة، u64::MAX آمن عمليًا).
    pub fn run(&mut self, begin: u64, until: u64, timeout_us: u64, count: usize) -> Result<RunStats, String> {
        let result = self.uc.emu_start(begin, until, timeout_us, count);
        let stopped_at = self.pc().unwrap_or(begin);
        let hit_bp = self
            .breakpoints
            .lock()
            .map(|b| b.contains(&stopped_at))
            .unwrap_or(false);

        match result {
            Ok(()) => Ok(RunStats {
                instructions: count as u64,
                hit_breakpoint: hit_bp,
                stopped_at,
            }),
            Err(e) => {
                // أخطاء مثل breakpoint تُعامل كإيقاف طبيعي.
                if hit_bp {
                    Ok(RunStats {
                        instructions: count as u64,
                        hit_breakpoint: true,
                        stopped_at,
                    })
                } else {
                    Err(format!("emu_start @0x{stopped_at:x}: {e}"))
                }
            }
        }
    }

    /// تشغيل "حتى التوقف" باستخدام عنوان غير صالح كـ until.
    pub fn run_forever(&mut self, begin: u64, timeout_us: u64, max_insns: usize) -> Result<RunStats, String> {
        self.run(begin, u64::MAX, timeout_us, max_insns)
    }

    /// الوصول المباشر لـ unicorn (للحالات المتقدمة).
    pub fn inner(&mut self) -> &mut Unicorn<'static, ()> {
        &mut self.uc
    }
}
