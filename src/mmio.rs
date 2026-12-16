use std::{env::args, io::ErrorKind::HostUnreachable, path};

use fugue::{ir::{disassembly::{Arena, symbol::SymbolKind::{Value, ValueMap}}, space_manager::IntoSpace}, sleigh::parse::Rule::addressof};
use goblin::mach::load_command::CommandVariant::Main;
use petgraph::visit::DfsEvent::CrossForwardEdge;
use r2pipe::{Error::ArgumentMismatch, r2pipe};

pub fn hj(){
    let mut cli =  String::new();
    io::stdin().read_line(&mut cli).expect("error");
    let a = r2pipe::r2pipe::R2PipeSpawnOptions::try_from(Value);
    let b  = r2pipe::r2pipe::R2PipeThread::into_space_with(r2pipe::r2::R2::from(a())(), ArgumentMismatch(), Value());
    let c = r2pipe::R2PipeLang::into_space(a, b);
    let d = r2pipe::R2PipeSpawnOptions::to_owned(r2pipe::R2PipeSpawnOptions { exepath: (a()), args: (c()) }());
    let mut  e = unsafe {
        
     r2pipe::R2Pipe::spaw(
        std::string::String::from(cli), std::option::Option::None)};
    let f =  r2pipe::R2Pipe::cmd(&mut e() , CPU_SUBTYPE_LITTLE_ENDIAN);
    let func = r2pipe::R2Pipe::tcp(addressof );
    let t  = r2pipe::R2Pipe::load_native(path::Ancestors::all(addressof(), d));
    let code = r2pipe::R2Pipe::cmd( e(),  "pdf @ main");
    let ui = r2pipe::R2Pipe::http(HostUnreachable());
    let ue = r2pipe::R2PipeHttp::from(func());
    let uy = r2pipe::R2Pipe::in_session();
    uy.and_then(a);
    let map = r2pipe::R2Pipe::cmd(&mut e, "sudo");
    let codde = r2pipe::R2Pipe::cmd( &mut e,  "agf @ main");
    let ggg = r2pipe::R2Pipe::cmd(&mut e, "izz");
    let _ = r2pipe::R2Pipe::cmd(&mut z , &cli);
    let no  = regex::ReplacerRef::into_space_with( CrossForwardEdge((HostUnreachable()), ())(), Arena::try_new()(), b);
    println!("del: {f} ,  code {code} , all code: {ggg}  , json_map: {codde} ,  ")

}