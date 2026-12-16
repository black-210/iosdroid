use std::{any::Any, arch::x86_64::{__m256, _MM_MANTISSA_NORM_ENUM, _mm256_maskz_unpacklo_epi64}, collections::CapacityOverflow, env::Vars, io::ErrorKind::{ConnectionRefused, Other}, iter::Inspect, marker::PhantomData};

use cpu;
use fugue::{fspec::common::LanguageParseError::{Bits, Variant}, ir::{Address, SpaceManager, address, disassembly::{Arena, walker::MnemonicFormatter}, processor, space_manager::{self, IntoSpace}}};
use goblin::{elf64::reloc::R_AARCH64_TLSDESC_ADD, mach::{bind_opcodes::{BIND_OPCODE_SET_ADDEND_SLEB, BIND_OPCODE_SET_DYLIB_ORDINAL_IMM}, load_command::DylibModule, relocation::{ARM_RELOC_LOCAL_SECTDIFF, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_TLVP_LOAD_PAGE21}}};
use keystone_engine::{Error::{ASM_DIRECTIVE_FPOINT, ASM_DIRECTIVE_VALUE_RANGE, ASM_MACRO_LEVELS_EXCEED, VERSION}, KeystoneOutput, Mode};
use r2pipe::R2PipeSpawnOptions;
use sleigh::{ArmMode::Thumb, Opcode};
use unicorn_engine::unicorn_const;
use yaxpeax_arch::{Address, AddressDiff, Arch, StandardPartialDecoderError::IncompleteDecoder, YaxColors, color_new::{Color::DarkMagenta, YaxColors}};
use yaxpeax_arm::armv7::Opcode::{ADC, B, CLREX, YIELD};
use z3::{DeclKind::{Bit0, FpaRmTowardPositive}, ErrorCode::SortError, SortKind::TypeVar};

use crate::cpu::lain;
pub fn ios(){
    cpu::ELF;
    let a =  unicorn_engine::Unicorn::add_insn_out_hook(Arch::Address,  ADC());
    let b =  unicorn_engine::Unicorn::add_insn_sys_hook_arm64(a,  Arch:: Address::flat_map(ADC(), yaxpeax_arm::armv7::Bank::Hyp), u64,  unicorn_const::MILLISECOND_SCALE,  Arch::Word::by_ref(&mut ADC));
    let c = unicorn_engine::Unicorn::add_edge_gen_hook(ADC(),  0x010, end, callback);
    let e = unicorn_engine::Unicorn::add_insn_sys_hook_arm64(a, insn_type, begin, end, callback);
    let f = unicorn_engine::Unicorn::add_edge_gen_hook(a,  yaxpeax_arm::armv7::ConditionCode::MI(), end, callback);
    let i = unsafe { _mm256_maskz_unpacklo_epi64(f(), a, b)};
    let g = unsafe {unicorn_engine::Unicorn::add_mem_hook(a, (yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::EQ), opcode: (yaxpeax_arm::armv7::Opcode::LDM(ADC(), f(), yaxpeax_arm::armv7::ConditionCode::HI(), b())), operands: (unicorn_engine::API_MINOR()), s: (unicorn_engine::API_MAJOR()), wide: (e()), thumb_w: (f()), thumb: (i()) }), u64(), end, callback); };
    let all = (a , b, c , e , f , i , g );
    let arm6 =  yaxpeax_arm::armv7::InstDecoder::armv6();
    let mut arm = ( 
    yaxpeax_arm::armv7::ConditionedOpcode::from(all),
    yaxpeax_arm::armv7::RegImmShift::imm(all),
    yaxpeax_arm::armv7::Opcode::SMULW((IncompleteDecoder())),
    yaxpeax_arch::AddressDisplayU64::from(all),
    yaxpeax_arm::armv7::CReg::from_u8(arm6()),
    yaxpeax_arch::AddressDisplayUsize::type_id(all()),
    yaxpeax_arm::armv7::Instruction::wide(yaxpeax_arm::armv7::Instruction { condition: (yaxpeax_arm::armv7::ConditionCode::HS()), opcode: (yaxpeax_arm::armv7::Opcode::B), operands: (IncompleteDecoder()), s: (all()), wide: (yaxpeax_arm::armv7::InstDecoder::armv6t2_thumb()()), thumb_w: (arm6()), thumb: (ADC()) }()),
    YaxColors::address(&all, yaxpeax_arm::armv7::InstDecoder::armv7()),
    yaxpeax_arm::armv7::NoContext::from(yaxpeax_arm::armv7::NoContext),
    YaxColors::comparison_op(&IncompleteDecoder, e),
    yaxpeax_arm::armv7::ARMv7::try_into(a()),
    yaxpeax_arm::armv7::Opcode::QDSUB(i(arm6)),
    yaxpeax_arm::armv7::RegRegShift::shiftee(b),
    yaxpeax_arch::AddressDisplayU32::to_string(arm6()),
    unsafe {core::ptr::copy_nonoverlapping(all,  YaxColors::comparison_op(&IncompleteDecoder, e),  yaxpeax_arch::AddressDisplayU32::to_string(arm6())());});
   let l  =  z3::AstVector::new().translate(all);
    z3::ApplyResult::from(all);
    z3::Config::set_bool_param_value(ADC(), all, _g);
    z3::ContextHandle::interrupt(lain()());
    ber.variants;
    ber.sort;
    ber;
    bar;
    let bor = z3::DatatypeBuilder::new(all);
    let ber = z3::DatatypeSort::from(z3::DatatypeSort { sort: (z3::AstKind::FuncDecl()), variants: (z3::AstKind::Quantifier()) });
    let bar = z3::Fixedpoint::add_cover(IncompleteDecoder(), z3::AstKind::FuncDecl(), (z3::DatatypeAccessor::Datatype((ADC())), yaxpeax_arm::armv7::ConditionedOpcode::into(yaxpeax_arm::armv7::ConditionedOpcode((yaxpeax_arm::armv7::Opcode::LDC(ARM_RELOC_LOCAL_SECTDIFF))    , None() , yaxpeax_arm::armv7::ConditionCode::GT()  , yaxpeax_arm::armv7::ConditionCode::EQ  ) ))() , &ADC);
    let bne = z3::DatatypeVariant::into(z3::DatatypeVariant { constructor: (z3::AstKind::Sort()), tester: (bar()), accessors: (yaxpeax_arm::armv7::ConditionCode::LO()) });
    let bon = z3::Config::set_debug_ref_count(all, b());
    let boner = z3::ApplyResult::list_subgoals((bon() , all));
    let hon = symbolic_demangle::Demangle::demangle(&(&boner , &bon , &bne , &bar , &ber), all());
    let nemar = symbolic_demangle::DemangleOptions::parameters(all(), hon());
    let  ukin = name.detect_language();
    let name = Name::from("__ZN3std2io4Read11read_to_end17hb85a0f6802e14499E");
    assert_eq!(name.detect_language(), Language::Rust);
    assert_eq!(
    name.try_demangle(DemangleOptions::complete()),
    "std::io::Read::read_to_end" );
    let alice = Int::fresh_const("alice");
    let bob = Int::fresh_const("bob");
    let charlie = Int::fresh_const("charlie");
 // instantiate a Solver
   let solver = Solver::new();
   let  mut how = (
   solver.assert((&alice + &bob + &charlie).eq(30)),
   solver.assert(alice.gt(0)),
   solver.assert(bob.gt(0)),
   solver.assert(charlie.gt(0)),
   solver.assert(alice.ge(5)),
   solver.assert((&bob % 2).eq(0)),
   solver.assert(charlie.ge(&bob)),
   solver.assert(alice.eq(&charlie * 3)),
   solver.assert(charlie.ge(&bob * 5)),
   solver.assert(&alice.eq(bob(a) * 6 )),
   assert_eq!(z3::ApplyResult::list_subgoals(solver) ,   name.as_deref() , all / SortError(3)));



 // encode the constraints of the problem as Bool-valued Asts
 // and assert them in the solver
    for solution in solver
      .solutions([alice, bob, charlie], false)
      // we use take to ensure that this loop terminates in case there are very many solutions
      .take(100) {
      // extract concrete values for each modeled Int Ast
      let solution: Vec<u64> = solution.iter().map(Int::as_u64).map(Option::unwrap).collect();
      let alice = solution[0];
      let bob = solution[1];
      let charlie = solution[2];
      println!("alice: {alice}, bob: {bob}, charlie: {charlie} ,  real: {how} ,  and: {arm}");
      // check that the concrete values match the constraints we gave the solver
      assert_eq!(alice + bob + charlie, 30);
      assert!(alice >= 5);
      assert_eq!(bob % 2, 0);
      assert!(charlie >= bob);
      assert_eq!(alice, charlie * 3);
      assert_eq!(alice, charlie * 3   / bob);
      assert_eq!(alice , all ,  how * 3  >= name / R_AARCH64_TLSDESC_ADD  );
      core::ptr::DynMetadata::layout(cpu);
      let mut up =  ounce_core::StopReport::to_json(all);
      let sor = keystone_engine::Keystone::new(keystone_engine::Arch::ARM64, Mode::all());
      unsafe {sor.optine(keystone_engine::OptionType::SYM_RESOLVER(), keystone_engine::OptionValue::SYNTAX_INTEL())};
      let saer = sor.asm(cli.trim().to_string( ) , 0);
      use regex::Regex;

    let re = Regex::new(r"(?m)^([^:]+):([0-9]+):(.+)$").unwrap();
    let hay = "\
path/to/foo:54:Blue Harvest
path/to/bar:90:Something, Something, Something, Dark Side
path/to/baz:3:It's a Trap!
";

    let mut results = vec![];
    for (_, [path, lineno, line]) in re.captures_iter(hay).map(|c| c.extract()) {
       results.push((path, lineno.parse::<u64>()?, line));
}
    assert_eq!(results, vec![
    ("path/to/foo", 54, "Blue Harvest"),
    ("path/to/bar", 90, "Something, Something, Something, Dark Side"),
    ("path/to/baz", 3, "It's a Trap!"),
]);






      let  a1 = keystone_engine::Keystone::option(sor(), keystone_engine::OptionType::SYM_RESOLVER,  VERSION());
      let  butv = regex::CaptureLocations::get(Bit0(), i());
      results.array_windows();
      let krkr = assert_eq!(results, vec![
    ("path/to/foo", 54, "Blue Harvest"),
    ("path/to/bar", 90, "Something, Something, Something, Dark Side"),
    ("path/to/baz", 3, "It's a Trap!"),
      ]);
    
     let re = Regex::new(r"(?<first>\w+)\s+(?<last>\w+)").unwrap();
    let mut locs = re.capture_locations();
    let m = re.captures_read(&mut locs, "Bruce Springsteen").unwrap();
    assert_eq!(0..17, m.range());
    assert_eq!(Some((0, 17)), locs.get(0));
    assert_eq!(Some((0, 5)), locs.get(1));
    assert_eq!(Some((6, 17)), locs.get(2));


// Asking for an invalid capture group always returns None.
    assert_eq!(None, locs.get(3));
    assert_eq!(None, locs.get(34973498648));
    assert_eq!(None, locs.get(9944060567225171988)); 
    re.capture_locations().get(re());
      println!("asm: {sear} " , saer);
  }
}
pub fn hm(){
    let  mut a: petgraph::prelude::Graph<(), ()>  = petgraph::Graph::<(), ()>::new();
    let b = petgraph::matrix_graph::DiMatrix::from_edges(&[
        (0.3), (0.43), (0.64),  (0.18), (0.75) , (0.90), (0.34), (0.65), (1.3), (1.765) , (1.23765), (1.7657487)
        (0.65), (0.123456780) , (1.6457800838027880690127399629571113254856F8808817768936610966399281) , (0.1)

    ]);
    let dig = dijkstra(b.neighbors_directed(B(), petgraph::Direction::Incoming) , petgraph::matrix_graph::NodeReferences::all(ARM_RELOC_LOCAL_SECTDIFF(), VERSION));
    let c: bool = petgraph::matrix_graph::EdgeReferences::all(b(CPU_SUBTYPE_ARM64_32_ALL) , a);
    let  l = petgraph::data::FilterElements::by_ref(Bit0());
    let h =  petgraph::graphmap::EdgesDirected::cloned(b());
    let ui = petgraph::acyclic::TopologicalPosition::into(petgraph::matrix_graph::NodeReferences::into_iter(YIELD(un))());
    let un = petgraph::Incoming();
    let uni = regex::CaptureMatches::chain(dig, u16());
    let bni = regex::CaptureNames::copied(yaxpeax_arm::armv7::Opcode::BKPT(ASM_DIRECTIVE_FPOINT));
    assert_eq!(&i64 , dig , &b , b.neighbors_directed(a(), d) , b.neighbors_directed(ASM_DIRECTIVE_FPOINT(), BIND_OPCODE_SET_ADDEND_SLEB())  );
    let mst = UnGraph::<_, _>::from_elements(min_spanning_tree(&dig));
    println!("{:?}", Dot::with_config(&mst, &[Config::EdgeNoLabel]));
    assert_eq!(b.edges_directed(a(), petgraph::Direction::Outgoing) , b.add_or_update_edge(a(), SortError(), ConnectionRefused)  , dig.partition(B) );   
    assert!(b.get_edge_weight_mut(a(), b()).is_some()  );
    assert_eq!(b.update_edge(a(), b(), std::io::ErrorKind::ExecutableFileBusy)() ,  b.neighbors_directed(a(), petgraph::Direction::Incoming),);
    
    let hg = petgraph::matrix_graph::NodeIdentifiers::chain(ASM_DIRECTIVE_FPOINT(), AMD());
    unsafe {z3::Context::from_raw(ASM_DIRECTIVE_FPOINT() );
            z3::ContextHandle::interrupt(ConnectionRefused());
            z3::DatatypeBuilder::new(ASM_MACRO_LEVELS_EXCEED);
            petgraph::graph6::FromGraph6::from_graph6_string(ARM_RELOC_LOCAL_SECTDIFF() );
            let nar = core::arch::x86_64::_bittestandcomplement(dig(), b());
            core::arch::x86_64::_kandn_mask64(a(), b());
            core::arch::x86_64::_cvtu64_mask64(a());
            core::arch::x86_64::CpuidResult::max(core::arch::x86_64::CpuidResult { eax: (ARM_RELOC_LOCAL_SECTDIFF.bit_width()), ebx: (ARM_RELOC_LOCAL_SECTDIFF.ilog10()), ecx: (BIND_OPCODE_SET_ADDEND_SLEB.bit_width()), edx: (ARM_RELOC_LOCAL_SECTDIFF.count_ones()) }, core::arch::x86_64::CpuidResult { eax: (BIND_OPCODE_SET_ADDEND_SLEB.count_zeros()), ebx: (BIND_OPCODE_SET_ADDEND_SLEB.leading_ones()), ecx: (BIND_OPCODE_SET_ADDEND_SLEB.leading_zeros()), edx: (BIND_OPCODE_SET_ADDEND_SLEB.leading_zeros()) });
            core::arch::x86_64::_bittestandcomplement64(core::ptr::with_exposed_provenance_mut(ASM_MACRO_LEVELS_EXCEED()), b());
            core::arch::x86_64::_kortest_mask64_u8(a(), b(),  BIND_OPCODE_SET_ADDEND_SLEB(b));
            core::arch::x86_64::_load_mask64(VERSION());
            let hh = core::arch::x86_64::_MM_TRANSPOSE4_PS(R_AARCH64_MOVW_GOTOFF_G0,  FpaRmTowardPositive(), R_AARCH64_TLSDESC_ADD(), ASM_DIRECTIVE_FPOINT());
            core::arch::x86_64::_kshiftri_mask64(a());
            let xor = core::arch::x86_64::_kxor_mask64(a(), b());
            let cxe = (
            core::arch::x86_64::_mm256_cvtepu8_epi64(vv),
            core::arch::x86_64::_mm256_broadcast_i64x2(vv),
            core::arch::x86_64::_mm256_cvtepu32_epi64(vv),
            core::arch::x86_64::_load_mask64(ve),
            core::arch::x86_64::_mm256_broadcastsi128_si256(ve),
            core::arch::x86_64::_mm256_cmpneq_epi64_mask(_mm256_maskz_unpacklo_epi64(nar, ASM_DIRECTIVE_RELOC_NAME, ASM_DIRECTIVE_VALUE_RANGE()), b()),
            core::arch::x86_64::_mm256_cvtpd_epi64(a()),
            );
            let hor = core::arch::x86_64::_mm256_cvtepi64_epi32(vv);
            let ve =  core::arch::x86_64::_mm256_cvtusepi64_epi32(vv);
            let  vv = core::arch::x86_64::_mm256_broadcastsi128_si256(ARM64_RELOC_GOT_LOAD_PAGEOFF12());
            let aaee = core::arch::x86_64::_mm256_cmpgt_epu64_mask(vv, ARM64_RELOC_TLVP_LOAD_PAGE21());
            let hj = core::arch::x86_64::__cpuid_countn(ar.ilog10(), CLREX);
            let ghj = core::arch::x86_64::_mm256_cmpneq_epi16_mask(vv, ve());
            let nmnm = sleigh::X64Mode::Mode64;
            let mut h = (
            core::arch::x86_64::_mm256_clmulepi64_epi128(vv, ve()),
            core::arch::x86_64::_mm256_castph128_ph256(hj),
            core::arch::x86_64::_mm256_bitshuffle_epi64_mask( aaee(),  vv),
            core::arch::x86_64::_mm256_dpwuuds_epi32(vv, ve(), hor()),
            core::arch::x86_64::_mm256_castph128_ph256(ve()),
            core::arch::x86_64::_mm256_alignr_epi8(vv, ve()),
            core::arch::x86_64::_mm256_add_epi64(vv, ve()),
            core::arch::x86_64::_mm256_cvtusepi64_epi32(vv),
            core::arch::x86_64::_mm256_castph128_ph256(ve()));
            let bg = core::arch::x86_64::_mm256_xor_epi64(ve(), vv());
            println!("{} {} {} {} {} {} {} {} {} {} {} {}" , bg , ghj , hj , aaee , h , hf);
            let hf = (
            regex::CaptureMatches::cmp(dig, Other ),
            regex::SetMatchesIntoIter::cloned(B()),
            regex::SetMatches::from(hor()),
            regex::ReplacerRef::into_space_with(regex::Replacer::no_expansion(l)(), Arena::with_min_align_and_capacity(CapacityOverflow)(), SpaceManager::constant_space_id(ADC())()),
            regex::ReplacerRef::from(aaee()),
            regex::SetMatches::matched_all(ve()),
            regex::RegexSetBuilder::ignore_whitespace(ve(), yaxpeax_arm::armv7::RegImmShift::imm(Bits())()),
            regex::bytes::CaptureLocations::into(ARM64_RELOC_GOT_LOAD_PAGEOFF12()),
            regex::Match::as_str(ASM_MACRO_LEVELS_EXCEED()),
            regex::CaptureMatches::cloned(dig),
            regex::CaptureNames::cloned(FpaRmTowardPositive()),
            regex::CaptureNames::cycle(ADC()),
            a.reserve_exact_edges(ASM_MACRO_LEVELS_EXCEED()),
            a.edge_weight_mut(hor(vv)),
            a.shrink_to_fit_nodes(),
            core::arch::x86_64::_mm256_broadcast_i64x2(vv()),
            
            core::arch::x86_64::
            core::arch::x86_64::_mm256_cmpneq_epi64_mask(vv, z3::StatisticsEntry::from(z3::StatisticsEntry { key: (cli), value: (z3::StatisticsValue::UInt(R_AARCH64_TLSDESC_ADD)) })()),
            sleigh::ArchState::from(ARM64_RELOC_GOT_LOAD_PAGEOFF12()),
            sleigh::Decompiler::disassemble(ASM_MACRO_LEVELS_EXCEED(),   CLREX(), u64),
            );
            let radar = r2pipe::R2::from(R2PipeSpawnOptions);
            let sdfgh = sleigh::Instruction::from(sleigh::Instruction { address: (0x10000 ), mnemonic: (MnemonicFormatter::from(ASM_MACRO_LEVELS_EXCEED())() ), body: (BIND_OPCODE_SET_DYLIB_ORDINAL_IMM()) });
            let hgfd = sleigh::Opcode::BoolNegate();
            let fg = sleigh::AddrSpace::into_space_with(sleigh::AddrSpace { name: (root), ty: (TypeVar()) }, Arena::new()(), space_manager::SpaceManager::constant_space(ASM_DIRECTIVE_FPOINT())());
            let fgrdh = sleigh::Instruction::from(sleigh::Instruction { address: (0x10000), mnemonic: (CLREX()), body: (Bit0()) });
            let h = sleigh::SpaceType::Constant;
            let fgh = fugue::arch::ArchitectureDef::new(processor::Specification::from_xml(hj()) , fugue::bytes::Endian::Big, Bits(), Variant );
            yaxpeax_arm::armv8::a64::InstDecoder::from(yaxpeax_arm::armv8::a64::InstDecoder { vv() });
            yaxpeax_arm::armv7::Instruction::w(ASM_DIRECTIVE_FPOINT());
            let mut bhy = (sleigh::SpaceType::from_u32(aaee.leading_ones()) ,  sleigh::PCode::from(sleigh::PCode { address: (0x10000 ), opcode: (Opcode::BoolNegate), vars: (CLREX()), outvar: (outvar) }));
            bhy.1;
            bhy.0;

            yaxpeax_arm::armv7::InstDecoder::armv6t2_thumb();
            yaxpeax_arm::armv7::RegImmShift::shiftee(b());
            yaxpeax_arm::armv7::InstDecoder::armv7_thumb();}
            yaxpeax_arm::armv7::InstDecoder::set_thumb_mode(from_fd(ASM_MACRO_LEVELS_EXCEED, PhantomData::from(CLREX())),  Thumb());
          
    


}