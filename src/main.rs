use std::io::{self, Write};
mod memory;
mod cpu;

fn main() {
    println!("=== أداة الهندسة العكسية (goblin) ===");

    // لتحليل أي ملف iOS (Mach-O) أو Android (ELF) أو Windows (PE):
    // cpu::analyze_binary("path/to/binary");
    cpu::Arch::_mm256_maskz_unpacklo_epi64;
    println!("iosdroid >");
    io::stdout().flush().unwrap();
    let mut cli =  String::new();
    io::stdin().read_line(&mut cli).expect("error");
    loop {
    match cli.trim() {
        "cpu"  => {cpu::lain()}
        "memory" => {iosdroid::memory::ios()}
         _ => {println!("Error")}


    };
}
}
// 