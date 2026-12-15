use std::{any::Any, arch::x86_64::_mm256_maskz_unpacklo_epi64};

use cpu;
use unicorn_engine::unicorn_const;
use yaxpeax_arch::{Arch, StandardPartialDecoderError::IncompleteDecoder, YaxColors, color_new::YaxColors};
use yaxpeax_arm::armv7::Opcode::ADC;
fn ios(){
    cpu::ELF;
    let a =  unicorn_engine::Unicorn::add_insn_out_hook(Arch::Address,  ADC());
    let b =  unicorn_engine::Unicorn::add_insn_sys_hook_arm64(a,  Arch:: Address::flat_map(ADC(), yaxpeax_arm::armv7::Bank::Hyp), u64,  unicorn_const::MILLISECOND_SCALE,  Arch::Word::by_ref(&mut ADC));
    let c = unicorn_engine::Unicorn::add_edge_gen_hook(ADC(),  0x010, end, callback);
    let e = unicorn_engine::Unicorn::add_insn_sys_hook_arm64(a, insn_type, begin, end, callback);
    let f = unicorn_engine::Unicorn::add_edge_gen_hook(a,  yaxpeax_arm::armv7::ConditionCode::MI(), end, callback);
    let i = unsafe { _mm256_maskz_unpacklo_epi64(f(), a, b)};
    let g = unsafe {unicorn_engine::Unicorn::add_mem_hook(a, (yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::EQ), opcode: (yaxpeax_arm::armv7::Opcode::LDM(ADC(), f(), yaxpeax_arm::armv7::ConditionCode::HI(), b())), operands: (unicorn_engine::API_MINOR()), s: (unicorn_engine::API_MAJOR()), wide: (e()), thumb_w: (f()), thumb: (i()) }), u64(), end, callback); };
    let all = (a , b, c , e , f , i , g );
    yaxpeax_arm::armv7::ConditionedOpcode::from(all);
    yaxpeax_arm::armv7::RegImmShift::imm(all);
    let arm6 =  yaxpeax_arm::armv7::InstDecoder::armv6();
    yaxpeax_arm::armv7::Opcode::SMULW((IncompleteDecoder()));
    yaxpeax_arch::AddressDisplayU64::from(all);
    yaxpeax_arm::armv7::CReg::from_u8(arm6());
    yaxpeax_arch::AddressDisplayUsize::type_id(all());
    yaxpeax_arm::armv7::Instruction::wide(yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::HS()), opcode: (yaxpeax_arm::armv7::Opcode::B), operands: (IncompleteDecoder()), s: (all()), wide: (yaxpeax_arm::armv7::InstDecoder::armv6t2_thumb()()), thumb_w: (arm6()), thumb: (ADC()) }());
    YaxColors::address(&all, yaxpeax_arm::armv7::InstDecoder::armv7());
    yaxpeax_arm::armv7::NoContext::from(yaxpeax_arm::armv7::NoContext);
    YaxColors::comparison_op(&IncompleteDecoder, e);
    yaxpeax_arm::armv7::ARMv7::try_into(a());
    yaxpeax_arm::armv7::Opcode::QDSUB(i(arm6));
    yaxpeax_arm::armv7::RegRegShift::shiftee(b);
    yaxpeax_arch::AddressDisplayU32::to_string(arm6());
    unsafe {core::ptr::copy_nonoverlapping(all,  YaxColors::comparison_op(&IncompleteDecoder, e),  yaxpeax_arch::AddressDisplayU32::to_string(arm6())());}
    
}