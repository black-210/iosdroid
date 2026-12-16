//! إطار عمل العتاد: Memory-Mapped I/O (MMIO) Devices Bus.
//!
//! الفكرة: كل جهاز عتاد يحتل نطاقاً من العناوين. المعالج يقرأ/يكتب
//! registers عبر `ldr/str`، والـ [`MmioBus`] يوجّه كل وصول إلى الجهاز
//! الصحيح بناءً على العنوان.
//!
//! الأجهزة الجاهزة:
//! - [`Uart16550`] : منفذ تسلسلي قياسي (THR/RBR/LSR/MSR/DLL/DLM)
//! - [`Gpio`]      : منافذ GPIO عامة (direction + data)
//! - [`Timer`]     : مؤقت بسيط بعدّاد قابل للبرمجة
//! - [`RawDevice`] : جهاز سجلات خام لربط أي عتاد مخصص

use std::collections::VecDeque;
use std::fmt;

/// خطأ عمليات MMIO.
#[derive(Debug)]
pub enum MmioError {
    /// العنوان لا يطابق أي جهاز مسجّل.
    Unmapped(u64),
    /// نوع الوصول غير صالح (مثلاً قراءة register للكتابة فقط).
    BadAccess { addr: u64, size: u32 },
}

impl fmt::Display for MmioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MmioError::Unmapped(a) => write!(f, "MMIO unmapped address 0x{a:x}"),
            MmioError::BadAccess { addr, size } => write!(f, "MMIO bad access @0x{addr:x} size={size}"),
        }
    }
}

/// واجهة جهاز عتاد مرتبط بالذاكرة.
///
/// `read`/`write` تستقبل **الإزاحة داخل الجهاز** (وليس العنوان الكامل)
/// و`size` بالحجم بايت (1/2/4/8).
pub trait MmioDevice {
    /// اسم الجهاز للتقارير.
    fn name(&self) -> &str;
    /// قراءة register. تُرجع `None` إذا كان الإزاحة غير صالحة.
    fn read(&mut self, offset: u64, size: u32) -> Option<u64>;
    /// كتابة register. تُرجع `false` إذا كان الإزاحة غير صالحة.
    fn write(&mut self, offset: u64, size: u32, value: u64) -> bool;
    /// reset الجهاز.
    fn reset(&mut self) {}
}

/// نوع write-only/read-only بسيط للسجلات.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegKind {
    ReadWrite,
    ReadOnly,
    WriteOnly,
}

/// جهاز سجلات خام عام — مفيد لربط أي عتاد مخصص بسرعة.
pub struct RawDevice {
    name: String,
    regs: Vec<(u64, u64, RegKind)>, // (offset, value, kind)
}

impl RawDevice {
    /// إنشاء جهاز بعدد `count` من السجلات متتالية تبدأ من offset 0.
    pub fn new(name: impl Into<String>, count: usize) -> Self {
        Self {
            name: name.into(),
            regs: (0..count as u64).map(|o| (o * 4, 0, RegKind::ReadWrite)).collect(),
        }
    }

    /// إضافة register مخصص يدوياً.
    pub fn with_reg(mut self, offset: u64, kind: RegKind) -> Self {
        self.regs.push((offset, 0, kind));
        self
    }

    fn find(&self, offset: u64) -> Option<usize> {
        self.regs.iter().position(|(o, _, _)| *o == offset)
    }
}

impl MmioDevice for RawDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&mut self, offset: u64, _size: u32) -> Option<u64> {
        self.find(offset).map(|i| self.regs[i].1)
    }

    fn write(&mut self, offset: u64, _size: u32, value: u64) -> bool {
        if let Some(i) = self.find(offset) {
            if self.regs[i].2 != RegKind::ReadOnly {
                self.regs[i].1 = value;
            }
            return true;
        }
        false
    }
}

/// UART 16550 — منفذ تسلسلي قياسي يستخدم في معظم firmware للـ debug.
///
/// السجلات القياسية (offset):
/// - 0x00: RBR (read) / THR (write) / DLL (divisor latch low)
/// - 0x01: IER / DLM
/// - 0x05: LSR (Line Status: bit0 data ready, bit5 THR empty, bit6 THRE)
/// - 0x06: MSR
/// - 0x07: SCR (scratch)
/// - 0x0C: MCR
pub struct Uart16550 {
    /// البيانات المرسلة من الجهاز (THR) — يمكن قراءتها من الخارج.
    pub tx_log: Vec<u8>,
    /// بيانات واردة لمحاكاتها (RBR).
    pub rx_queue: VecDeque<u8>,
    lsr: u8,
    scratch: u64,
    ier: u64,
    dll: u64,
    dlm: u64,
}

impl Uart16550 {
    pub fn new() -> Self {
        Self {
            tx_log: Vec::new(),
            rx_queue: VecDeque::new(),
            // LSR: DR=0, THRE=1, TEMT=1 → 0x60
            lsr: 0x60,
            scratch: 0,
            ier: 0,
            dll: 0,
            dlm: 0,
        }
    }

    /// محاكاة وصول بيانات واردة.
    pub fn feed_byte(&mut self, b: u8) {
        self.rx_queue.push_back(b);
        self.lsr |= 0x01; // data ready
    }
}

impl Default for Uart16550 {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Uart16550 {
    fn name(&self) -> &str {
        "uart16550"
    }

    fn read(&mut self, offset: u64, _size: u32) -> Option<u64> {
        match offset {
            0x00 => {
                // RBR أو DLL حسب DLAB (نبسط: نرجع RX أو DLL)
                if let Some(b) = self.rx_queue.pop_front() {
                    self.lsr &= !0x01;
                    if self.rx_queue.is_empty() {
                        self.lsr &= !0x01;
                    }
                    Some(b as u64)
                } else {
                    Some(self.dll)
                }
            }
            0x01 => Some(self.dlm),
            0x05 => Some(self.lsr as u64),
            0x06 => Some(0x60), // MSR: DCD+DSR+CTS typical
            0x07 => Some(self.scratch),
            0x08 => Some(self.ier),
            _ => None,
        }
    }

    fn write(&mut self, offset: u64, _size: u32, value: u64) -> bool {
        match offset {
            0x00 => {
                // THR: بايت مرسل
                self.tx_log.push(value as u8);
                true
            }
            0x01 => {
                self.dlm = value & 0xff;
                true
            }
            0x05 => {
                // LSR write ignored (read-only في العتاد الحقيقي)
                true
            }
            0x07 => {
                self.scratch = value;
                true
            }
            0x08 => {
                self.ier = value;
                true
            }
            _ => false,
        }
    }
}

/// GPIO بسيط: اتجاه (input/output) + بيانات.
pub struct Gpio {
    name: String,
    /// عدد الأرجل.
    pub width: u32,
    direction: Vec<bool>, // true = output
    output_latch: Vec<bool>,
    input_state: Vec<bool>,
}

impl Gpio {
    /// `width` عدد الأرجل (1..=32).
    pub fn new(name: impl Into<String>, width: u32) -> Self {
        let width = width.clamp(1, 32);
        Self {
            name: name.into(),
            width,
            direction: vec![false; width as usize],
            output_latch: vec![false; width as usize],
            input_state: vec![false; width as usize],
        }
    }

    /// محاكاة تغيّر دخل خارجي.
    pub fn set_input(&mut self, pin: u32, value: bool) {
        if (pin as usize) < self.input_state.len() {
            self.input_state[pin as usize] = value;
        }
    }
}

impl MmioDevice for Gpio {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&mut self, offset: u64, _size: u32) -> Option<u64> {
        match offset {
            0x00 => {
                // data register
                let mut v = 0u64;
                for i in 0..self.width as usize {
                    let bit = if self.direction[i] {
                        self.output_latch[i]
                    } else {
                        self.input_state[i]
                    };
                    if bit {
                        v |= 1 << i;
                    }
                }
                Some(v)
            }
            0x04 => {
                // direction register
                let mut v = 0u64;
                for (i, &d) in self.direction.iter().enumerate() {
                    if d {
                        v |= 1 << i;
                    }
                }
                Some(v)
            }
            _ => None,
        }
    }

    fn write(&mut self, offset: u64, _size: u32, value: u64) -> bool {
        match offset {
            0x00 => {
                for i in 0..self.width as usize {
                    self.output_latch[i] = (value >> i) & 1 == 1;
                }
                true
            }
            0x04 => {
                for i in 0..self.width as usize {
                    self.direction[i] = (value >> i) & 1 == 1;
                }
                true
            }
            _ => false,
        }
    }
}

/// مؤقت عام بعدّاد (شبيه بـ SysTick).
/// - 0x00: LOAD (قيمة التحميل)
/// - 0x04: VALUE (العدّاد الحالي — ينقص مع الوقت)
/// - 0x08: CONTROL (enable)
/// - 0x0C: INTCLR
pub struct Timer {
    load: u64,
    counter: u64,
    control: u64,
    int_status: bool,
}

impl Timer {
    pub fn new() -> Self {
        Self {
            load: 0,
            counter: 0,
            control: 0,
            int_status: false,
        }
    }

    /// تقديم الوقت: `ticks` عدد الدورات.
    /// (يُستدعى خارجياً أو من خطاف زمني في المحاكي).
    pub fn tick(&mut self, ticks: u64) {
        if self.control & 1 == 1 {
            if self.counter >= ticks {
                self.counter -= ticks;
            } else {
                self.counter = self.load.wrapping_sub(ticks - self.counter);
                self.int_status = true;
            }
        }
    }
}

impl Default for Timer {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Timer {
    fn name(&self) -> &str {
        "timer"
    }

    fn read(&mut self, offset: u64, _size: u32) -> Option<u64> {
        match offset {
            0x00 => Some(self.load),
            0x04 => Some(self.counter),
            0x08 => Some(self.control),
            0x0C => Some(if self.int_status { 1 } else { 0 }),
            _ => None,
        }
    }

    fn write(&mut self, offset: u64, _size: u32, value: u64) -> bool {
        match offset {
            0x00 => {
                self.load = value;
                if self.control & 1 == 1 {
                    self.counter = value;
                }
                true
            }
            0x04 => {
                self.counter = value;
                true
            }
            0x08 => {
                self.control = value & 0xf;
                if self.control & 1 == 1 && self.counter == 0 {
                    self.counter = self.load;
                }
                true
            }
            0x0C => {
                self.int_status = false;
                true
            }
            _ => false,
        }
    }
}

/// منطقة جهاز واحدة داخل الناقل.
pub struct MmioRegion {
    /// العنوان الأساسي في فضاء العناوين.
    pub base: u64,
    /// حجم المنطقة بالبايت.
    pub size: u64,
    /// الجهاز المالك.
    pub device: Box<dyn MmioDevice>,
}

/// الناقل الرئيسي: يربط أجهزة MMIO معاً ويوجّه الوصول حسب العنوان.
pub struct MmioBus {
    regions: Vec<MmioRegion>,
    /// سجل عمليات الوصول (اختياري — للتتبع).
    pub access_log: Vec<MmioAccess>,
    /// حد أقصى لسجل العمليات (0 = بلا حد).
    pub log_limit: usize,
}

/// سجل عملية وصول واحدة.
#[derive(Debug, Clone)]
pub struct MmioAccess {
    pub is_write: bool,
    pub addr: u64,
    pub offset: u64,
    pub size: u32,
    pub value: u64,
}

impl MmioBus {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            access_log: Vec::new(),
            log_limit: 10_000,
        }
    }

    /// إضافة جهاز على عنوان أساسي وحجم.
    pub fn map(&mut self, base: u64, size: u64, device: impl MmioDevice + 'static) {
        self.regions.push(MmioRegion {
            base,
            size,
            device: Box::new(device),
        });
    }

    /// إيجاد المنطقة التي تحتوي `addr`.
    fn find(&self, addr: u64) -> Option<(usize, u64)> {
        for (i, r) in self.regions.iter().enumerate() {
            if addr >= r.base && addr < r.base + r.size {
                return Some((i, addr - r.base));
            }
        }
        None
    }

    /// قراءة `size` بايت من `addr`. تُرجع `None` إذا كان غير معيّن.
    /// ملاحظة: الوصول يجب أن يكون aligned على حجم `size`.
    pub fn read(&mut self, addr: u64, size: u32) -> Option<u64> {
        let (idx, off) = self.find(addr)?;
        let val = self.regions[idx].device.read(off, size);
        self.log(false, addr, off, size, val.unwrap_or(0));
        val
    }

    /// كتابة `value` (بعرض `size` بايت) على `addr`.
    /// تُرجع `true` إذا تمت المعالجة.
    pub fn write(&mut self, addr: u64, size: u32, value: u64) -> bool {
        if let Some((idx, off)) = self.find(addr) {
            let ok = self.regions[idx].device.write(off, size, value);
            self.log(true, addr, off, size, value);
            return ok;
        }
        false
    }

    /// قراءة مع تسجيل تلقائي — يستخدمها emulate.rs.
    /// تُرجع `(value, device_offset)` إذا كان العنوان معروفاً.
    pub fn read_with_size(&mut self, addr: u64, size: u32) -> Option<(u64, u64)> {
        let (idx, off) = self.find(addr)?;
        let val = self.regions[idx].device.read(off, size);
        let v = val.unwrap_or(0);
        self.log(false, addr, off, size, v);
        Some((v, off))
    }

    /// كتابة من الـ emulator — يمرّر الحجم من hook.
    pub fn write_sized(&mut self, addr: u64, size: u32, value: u64) -> bool {
        if let Some((idx, off)) = self.find(addr) {
            let ok = self.regions[idx].device.write(off, size, value);
            self.log(true, addr, off, size, value);
            return ok;
        }
        false
    }

    fn log(&mut self, is_write: bool, addr: u64, offset: u64, size: u32, value: u64) {
        if self.log_limit == 0 || self.access_log.len() < self.log_limit {
            self.access_log.push(MmioAccess {
                is_write,
                addr,
                offset,
                size,
                value,
            });
        }
    }

    /// قائمة الأجهزة المسجلة (للعرض).
    pub fn device_names(&self) -> Vec<String> {
        self.regions.iter().map(|r| format!("{}@0x{:x}", r.device.name(), r.base)).collect()
    }

    /// الوصول للـ regions (قراءة فقط) — يستخدمه emulate.rs للتعيين.
    pub fn regions(&self) -> &[MmioRegion] {
        &self.regions
    }

    /// إفراغ سجل الوصول.
    pub fn clear_log(&mut self) {
        self.access_log.clear();
    }
}

impl Default for MmioBus {
    fn default() -> Self {
        Self::new()
    }
}
