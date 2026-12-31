//! `unlang` driver CLI.
//!
//! For now this is a thin harness that builds a demo IR module and runs it
//! through the reference interpreter, so the whole pipeline is exercisable from
//! the command line. The VM-generation and compile subcommands land here as
//! those crates come online.

use unlang_ir::builder::shorthand::{I64, VOID};
use unlang_ir::builder::ModuleBuilder;
use unlang_ir::{CmpOp, FuncRef, FuncType, IntBinOp, IntWidth, Module, SecurityLevel};
use unlang_reference::{run_func, Value};
use unlang_vmgen::{compare, lower_module, verify_cases, GenOptions};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("demo") | None => demo(),
        Some("vm") => vm_demo(),
        Some("dump") => dump_check(),
        Some("check") => {
            let n: i64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
                eprintln!("usage: unlang check <serial-as-i64>");
                std::process::exit(2);
            });
            run_check(n);
        }
        Some(other) => {
            eprintln!("unknown subcommand {other:?}; try `demo`, `vm`, `dump` or `check <n>`");
            std::process::exit(2);
        }
    }
}

// ---- a "secret" serial-key check, for the reverse-engineering exercise -----
//
// fn check(serial) -> bool { ((serial ^ K) + ADD) == TARGET }
// The accepted serial is hidden only inside the generated artifact.

const CHECK_K: i64 = 0x9E37_79B1;
const CHECK_ADD: i64 = 1337;
const CHECK_TARGET: i64 = 1_083_886_743;

fn build_check() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::{BOOL, I64 as TI64};
    use unlang_ir::CmpOp;
    let mut m = ModuleBuilder::new("keycheck");
    let mut f = m.begin_func("check", &[TI64], BOOL, SecurityLevel::Max);
    let serial = f.params()[0];
    let k = f.iconst(CHECK_K, IntWidth::I64);
    let a = f.int_bin(IntBinOp::Xor, serial, k);
    let add = f.iconst(CHECK_ADD, IntWidth::I64);
    let b = f.int_bin(IntBinOp::Add, a, add);
    let target = f.iconst(CHECK_TARGET, IntWidth::I64);
    let r = f.icmp(CmpOp::Eq, b, target);
    f.ret(Some(r));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

/// Dump the *obfuscated, name-stripped* artifact — the attacker's view.
fn dump_check() {
    let (module, _) = build_check();
    let artifact = lower_module(&module, GenOptions::production(0xA5A5));
    println!("// obfuscated artifact for a serial-key check (production build)");
    println!("// {} program(s)\n", artifact.programs.len());
    for (i, p) in artifact.programs.iter().enumerate() {
        println!(
            "program #{i}: entry=state{} slots={} states={}",
            p.entry,
            p.n_slots,
            p.states.len()
        );
        for (si, st) in p.states.iter().enumerate() {
            println!("  state{si:>2}: {:?}  ->  {:?}", st.effect, st.control);
        }
    }
}

/// Run the key check on a candidate serial.
fn run_check(n: i64) {
    let (module, r) = build_check();
    let artifact = lower_module(&module, GenOptions::production(0xA5A5));
    let obs = unlang_vm::observe(&artifact, unlang_vm::ProgramId(r.0), &[Value::Int(n as u64, IntWidth::I64)]);
    let accepted = matches!(obs.ret, Some(Value::Bool(true)));
    println!("check({n}) = {} (ret {:?})", if accepted { "ACCEPTED" } else { "rejected" }, obs.ret);
}

/// Build `fn main() { print_i64(sum(1..=n)); }`-style demo module.
fn build_demo() -> (Module, FuncRef) {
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
    (m.finish(), r)
}

/// Run the demo through the reference oracle.
fn demo() {
    let (module, r) = build_demo();
    println!("{module:?}");
    println!("--- oracle run with n = 100 ---");
    let obs = run_func(&module, r, &[Value::Int(100, IntWidth::I64)]);
    print!("{}", obs.output_string());
    println!("ret = {:?}, trap = {:?}", obs.ret, obs.trap);
}

/// Lower the demo into a flattened VM artifact, verify it against the oracle,
/// and run it through the meta-interpreter.
fn vm_demo() {
    let (module, r) = build_demo();
    let artifact = lower_module(&module, GenOptions::default());

    println!(
        "generated artifact: {} program(s), {} states total (seed {}, debug {})",
        artifact.meta.program_count,
        artifact.meta.total_states,
        artifact.meta.seed,
        artifact.meta.debug,
    );

    let cases: Vec<Vec<Value>> = [1i64, 10, 100, 1000]
        .iter()
        .map(|&n| vec![Value::Int(n as u64, IntWidth::I64)])
        .collect();
    let report = verify_cases(&module, &artifact, r, &cases);
    println!(
        "verified against oracle: {} / {} cases ok",
        report.cases_run - report.mismatches.len(),
        report.cases_run,
    );

    println!("--- VM run with n = 100 ---");
    let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(100, IntWidth::I64)]);
    print!("{}", String::from_utf8_lossy(&obs.output));
    println!("ret = {:?}, fault = {:?}", obs.ret, obs.fault);

    // Two production builds of the same source: structurally diverse, yet both
    // still run identically.
    let prod_a = lower_module(&module, GenOptions::production(1));
    let prod_b = lower_module(&module, GenOptions::production(2));
    let div = compare(&prod_a, &prod_b);
    println!("\n--- diversity of two production builds (seeds 1, 2) ---");
    println!(
        "build A: {} states, {} slots, fingerprint {:016x}",
        div.metrics_a.total_states, div.metrics_a.total_slots, div.fingerprint_a
    );
    println!(
        "build B: {} states, {} slots, fingerprint {:016x}",
        div.metrics_b.total_states, div.metrics_b.total_slots, div.fingerprint_b
    );
    println!("structurally distinct: {}", div.distinct());
    let ra = unlang_vm::observe_entry(&prod_a, &[Value::Int(100, IntWidth::I64)]).ret;
    let rb = unlang_vm::observe_entry(&prod_b, &[Value::Int(100, IntWidth::I64)]).ret;
    println!("both still compute n=100 -> {ra:?} / {rb:?}");
}
