use goblin::mach::relocation::ARM64_RELOC_BRANCH26;
use unicorn_engine::unicorn_const::{Arch, Mode};
use unicorn_engine::Unicorn;
use yaxpeax_arch::{Colorize, YaxColors};
pub fn lain(){
    let emu =  unicorn_engine::Unicorn::new(Arch::ARH, Mode::LLL);
    unicorn_engine::Unicorn::add_insn_invalid_hook(emo, RegisterARM64 );
    unicorn_engine::Unicorn::mmio_map(Arch::ARM64,  OXFFF, emu(),  RegisterARM64, AsMut);
    yaxpeax_arch::AddressDiff::ne(Arch::ARM64, 0XFFF());
    
    let _emu = Unicorn::new(Arch::ARM64, Mode::LITTLE_ENDIAN);
    let redar =  yaxpeax_arch::ReaderBuilder::read_from(data);
    let mut addres : A::Address = reader.total_offset();
    let mut data = &[0x94 , 0x40 , 0x70  , 0x10 , 0x15 , 0x80 , 0x30 , 0xFF02 , 0xf10] ;
    YaxColors::arithmetic_op(data, None);
    let pm = yaxpeax_arm::armv7::ConditionedOpcode::from(DataInCode((goblin::mach::load_command::LinkeditDataCommand { cmd: (u32), cmdsize: (addres), dataoff: (data()), datasize: (addres) }))());
    let decoder = A::Decoder::default();
    let decpder_mut = decoder.decode(&mut redar);
    let pn = yaxpeax_arm::armv8::a64::InstDecoder::default();
    yaxpeax_arch::AddressDisplayUsize::from(data());
    let   o = yaxpeax_arm::armv7::RegShiftStyle::RegImm((decpder_mut));
    let _ke = yaxpeax_arch::NoColors::control_flow_op(
        &yaxpeax_arch::NoColors,
        &[],
    );   
    let ko = unsafe {yaxpeax_arch::AddrParse::parse_from(decpder_mut())};
    let _o = yaxpeax_arm::armv7::RegShiftStyle::RegReg((decpder_mut()));
    let nar = yaxpeax_arch::AddressBase::Diff::all(&mut addres, emu);
    let holy = yaxpeax_arm::armv8::a64::SIMDSizeCode::B(Ok(()));
    let ok = unsafe {yaxpeax_arm::armv7::Instruction::from(yaxpeax_arm::armv7::Instruction {condition: (yaxpeax_arm::armv7::ConditionCode::LO), opcode: (yaxpeax_arm::armv7::Opcode::SMAL(nar, _emu())), operands: (decoder()), s: (yaxpeax_arm::armv7::ConditionCode::VS()), wide: (yaxpeax_arm::armv7::ConditionCode::GE()), thumb_w: (yaxpeax_arm::armv7::Bank::Fiq()), thumb: (yaxpeax_arm::armv7::StatusRegMask::APSR_NZCVQG())})}; 
    let  k = unsafe {(yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::GE), opcode: (yaxpeax_arm::armv7::Opcode::ADD), operands: (decpder_mut()), s: (yaxpeax_arm::armv7::ConditionCode::LE()), wide: (addres()), thumb_w: (yaxpeax_arm::armv7::DecodeError::InvalidOpcode()), thumb: (decoder(None)) })};
    let okp =  YaxColors::address(data, addres);
    let oo  = unsafe { (yaxpeax_arm::armv8::a64::Instruction { opcode: (yaxpeax_arm::armv8::a64::Opcode::AESMC()), operands: (yaxpeax_arm::armv8::a64::Opcode::ADDHN()) })};
    let loser = unsafe {
        yaxpeax_arm::armv7::InstDecoder::armv6t2_thumb();
        yaxpeax_arm::armv7::StatusRegMask::APSR_NZCVQG;
        yaxpeax_arm::armv8::a64::SizeCode::from(yaxpeax_arm::armv8::a64::SizeCode::X );
        yaxpeax_arm::armv7::RegRegShift::shifter(k());
        unicorn_engine::Unicorn::add_insn_invalid_hook(holy, emu);
        yaxpeax_arch::InstructionAlias::compute_alias(data);
        yaxpeax_arm::armv7::RegImmShift::into(decpder_mut);
        yaxpeax_arm::armv8::a64::InstDecoder::clamp(yaxpeax_arm::armv8::a64::InstDecoder {  _ke()}, yaxpeax_arm::armv8::a64::InstDecoder { add_insn_invalid_hook(addres) }, redar());
        unicorn_engine::MmioCallbackScope::from(unicorn_engine::MmioCallbackScope { regions: (addres.count_ones()()), read_callback: (Option()), write_callback: (decoder) });
        unicorn_engine::Unicorn::add_insn_sys_hook_arm64(_o(), decpder_mut(), yaxpeax_arch::StandardDecodeError::ExhaustedInput(), addres() , yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::NE()), opcode: (yaxpeax_arm::armv7::Opcode::SMLALD(decoder.is_some())), operands: (_o()), s: ( _emu() ), wide: (decoder.is_some()), thumb_w: (nar()), thumb: (yaxpeax_arch::AddressBounds::ADD()) }) ();
        yaxpeax_arm::armv7::Opcode::STC2((decpder_mut.imm()));
        yaxpeax_arch::Decoder::decode(decoder.as_slice(), &mut addres.count_ones());
        yaxpeax_arm::armv8::a64::SysOps::op1(pn(_emu));
        yaxpeax_arm::armv7::ConditionedOpcode::colorize(&mut yaxpeax_arm::armv7::ConditionedOpcode((yaxpeax_arm::armv7::Opcode::ADC), (decoder.is_none()), (decoder.is_some()), (yaxpeax_arm::armv7::ConditionCode::HS())), data, holy);
        yaxpeax_arch::AddressDiff::from_const(decpder_mut);
        unicorn_engine::UnicornInner::from(unicorn_engine::UnicornInner { handle: (decoder), ffi: (redar), arch: (ARM64_RELOC_BRANCH26), hooks: (None()), mmio_callbacks: (yaxpeax_arm::armv7::DecodeError::ExhaustedInput()), data });

    };
    loop {
        match decoe_me{
            Ok(ref inst) => {
                println!("{} {} {}  {} {} {} {}" , addres.count_ones() , inst , k , loser , ok , oo , k) ;
                decode_res = decoder.decode(&mut reader);
                address = reader.total_offset();
                addres.bit_width();
                oo.operands;
                k.condition;
                k.thumb_w;
                ok.opcode;
                k.condition;
                k.s;
                k;
                k = yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::GE), opcode: (yaxpeax_arm::armv7::Opcode::STC(ARM64_RELOC_BRANCH26)), operands: (_ke()), s: (decoder.is_none()), wide: (redar), thumb_w: (nar), thumb: ( k()) };
                oo = yaxpeax_arm::armv8::a64::Instruction { opcode: (yaxpeax_arm::armv8::a64::Opcode::DSB(ARM64_RELOC_BRANCH26)), operands: (nar()) };
                ok = yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::EQ), opcode: (yaxpeax_arm::armv7::Opcode::MRRC(ARM64_RELOC_BRANCH26, ARM64_RELOC_BRANCH26)), operands: (data()), s: (redar), wide: (nar), thumb_w: (holy()), thumb: (decoder.is_some()) } ;
                
                ko.as_deref_mut();
                



            }
            Err(e) => {
                    println!("{}: decode error: {}", address.show(), e);
                    break;
            }
        }
    }

 } 



    


