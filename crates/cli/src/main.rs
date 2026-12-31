//! `unlang` driver CLI.
//!
//! For now this is a thin harness that builds a demo IR module and runs it
//! through the reference interpreter, so the whole pipeline is exercisable from
//! the command line. The VM-generation and compile subcommands land here as
//! those crates come online.

use unlang_ir::builder::shorthand::{I64, VOID};
use unlang_ir::builder::ModuleBuilder;
use unlang_ir::{CmpOp, FuncType, IntBinOp, IntWidth, SecurityLevel};
use unlang_reference::{run_func, Value};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("demo") | None => demo(),
        Some(other) => {
            eprintln!("unknown subcommand {other:?}; try `demo`");
            std::process::exit(2);
        }
    }
}

/// Build `fn main() { print_i64(sum(1..=n)); }`-style demo and run it.
fn demo() {
    let mut m = ModuleBuilder::new("demo");
    let print = m.host_call(
        "print_i64",
        FuncType {
            params: vec![I64],
            ret: VOID,
        },
    );

    let mut f = m.begin_func("sum_and_print", &[I64], I64, SecurityLevel::Normal);
    let n = f.params()[0];
    let header = f.new_block();
    let body = f.new_block();
    let exit = f.new_block();
    let zero = f.iconst(0, IntWidth::I64);
    let one = f.iconst(1, IntWidth::I64);
    f.br(header, vec![zero, one]);
    let acc = f.add_block_param(header, I64);
    let i = f.add_block_param(header, I64);
    f.switch_to(header);
    let cond = f.icmp(CmpOp::Le { signed: true }, i, n);
    f.cond_br(cond, body, vec![acc, i], exit, vec![acc]);
    let bacc = f.add_block_param(body, I64);
    let bi = f.add_block_param(body, I64);
    f.switch_to(body);
    let nacc = f.int_bin(IntBinOp::Add, bacc, bi);
    let one2 = f.iconst(1, IntWidth::I64);
    let ni = f.int_bin(IntBinOp::Add, bi, one2);
    f.br(header, vec![nacc, ni]);
    let eacc = f.add_block_param(exit, I64);
    f.switch_to(exit);
    f.host_call(print, VOID, vec![eacc]);
    f.ret(Some(eacc));
    let r = m.finish_func(f);
    m.set_entry(r);
    let module = m.finish();

    println!("{module:?}");
    println!("--- running with n = 100 ---");
    let obs = run_func(&module, r, &[Value::Int(100, IntWidth::I64)]);
    print!("{}", obs.output_string());
    println!("ret = {:?}, trap = {:?}", obs.ret, obs.trap);
}
