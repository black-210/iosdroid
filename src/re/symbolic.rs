//! مساعدات `z3` للتحليل الرمزي:
//! حل قيود رياضية، التحقق منSAT، وبناء نماذج.
//!
//! مفيد للتحقق من شروط checker في الـ crackmes،
//! أو لاشتقاق قيود على مدخلات firmware.

use z3::{Config, Context, SatResult, Solver};
use z3::ast::{Bool, Int, BV};

/// جلسة symbolic تملك الـ Context lifetime.
///
/// ```ignore
/// let s = symbolic::Session::new();
/// let x = s.int("x");
/// let y = s.int("y");
/// s.assert(&x.add(&y).eq(&Int::from_i64(&s.ctx, 10)));
/// let model = s.solve(&[x.clone(), y.clone()]);
/// ```
pub struct Session<'ctx> {
    pub ctx: Context,
    _marker: std::marker::PhantomData<&'ctx ()>,
}

impl<'ctx> Session<'ctx> {
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&Config::new()),
            _marker: std::marker::PhantomData,
        }
    }

    /// إنشاء متغير صحيح رمزي.
    pub fn int(&self, name: &str) -> Int<'ctx> {
        Int::new_const(&self.ctx, name)
    }

    /// إنشاء متغير bit-vector.
    pub fn bv(&self, name: &str, bits: u32) -> BV<'ctx> {
        BV::new_const(&self.ctx, name, bits)
    }

    /// إنشاء Solver مرتبط بنفس الـ context.
    pub fn solver(&self) -> Solver<'ctx> {
        Solver::new(&self.ctx)
    }

    /// حل مجموعة متغيرات وإرجاع قيمها (i64) إذا كان SAT.
    /// يُرجع `None` إذا كان UNSAT أو UNKNOWN.
    pub fn solve_ints(&self, vars: &[Int<'ctx>]) -> Option<Vec<Option<i64>>> {
        let solver = self.solver();
        match solver.check() {
            SatResult::Sat => {
                let model = solver.get_model()?;
                Some(
                    vars.iter()
                        .map(|v| {
                            model
                                .eval(v, true)
                                .and_then(|val| val.as_i64())
                        })
                        .collect(),
                )
            }
            _ => None,
        }
    }
}

/// مثيل عملي: إيجاد (a,b) بحيث a + b = target و a,b > 0.
/// يُرجع أول حل.
pub fn solve_sum(target: i64) -> Option<(i64, i64)> {
    let session = Session::new();
    let a = session.int("a");
    let b = session.int("b");
    let zero = Int::from_i64(&session.ctx, 0);
    let solver = session.solver();
    solver.assert(&a.gt(&zero));
    solver.assert(&b.gt(&zero));
    solver.assert(&a.add(&b).eq(&Int::from_i64(&session.ctx, target)));
    match solver.check() {
        SatResult::Sat => {
            let model = solver.get_model()?;
            let av = model.eval(&a, true)?.as_i64()?;
            let bv = model.eval(&b, true)?.as_i64()?;
            Some((av, bv))
        }
        _ => None,
    }
}

/// التحقق من satisfiability لقائمة شروط Bool.
pub fn check_sat(ctx: &Context, conds: &[Bool]) -> SatResult {
    let solver = Solver::new(ctx);
    for c in conds {
        solver.assert(c);
    }
    solver.check()
}
