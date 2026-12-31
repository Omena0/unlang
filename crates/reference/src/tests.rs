//! End-to-end tests of the reference interpreter over hand-built IR.

use crate::{run_func, Value};
use unlang_ir::builder::shorthand::{I64, VOID};
use unlang_ir::builder::ModuleBuilder;
use unlang_ir::{CmpOp, FuncType, IntBinOp, IntWidth, SecurityLevel};

fn i64v(v: i64) -> Value {
    Value::Int(v as u64, IntWidth::I64)
}

#[test]
fn arithmetic_add() {
    let mut m = ModuleBuilder::new("arith");
    let mut f = m.begin_func("add", &[I64, I64], I64, SecurityLevel::Normal);
    let ps = f.params();
    let s = f.int_bin(IntBinOp::Add, ps[0], ps[1]);
    f.ret(Some(s));
    let r = m.finish_func(f);
    let module = m.finish();

    let obs = run_func(&module, r, &[i64v(20), i64v(22)]);
    assert_eq!(obs.trap, None);
    assert_eq!(obs.ret, Some(i64v(42)));
}

#[test]
fn loop_sum_1_to_n() {
    // acc = 0; for i in 1..=n { acc += i }; return acc
    let mut m = ModuleBuilder::new("loopsum");
    let mut f = m.begin_func("sum", &[I64], I64, SecurityLevel::Normal);
    let n = f.params()[0];

    let header = f.new_block();
    let body = f.new_block();
    let exit = f.new_block();

    // entry: br header(0, 1)
    let zero = f.iconst(0, IntWidth::I64);
    let one = f.iconst(1, IntWidth::I64);
    f.br(header, vec![zero, one]);

    // header(acc, i): cond = i <= n ; condbr cond -> body(acc,i) : exit(acc)
    let acc = f.add_block_param(header, I64);
    let i = f.add_block_param(header, I64);
    f.switch_to(header);
    let cond = f.icmp(CmpOp::Le { signed: true }, i, n);
    f.cond_br(cond, body, vec![acc, i], exit, vec![acc]);

    // body(acc,i): acc' = acc+i; i' = i+1; br header(acc', i')
    let bacc = f.add_block_param(body, I64);
    let bi = f.add_block_param(body, I64);
    f.switch_to(body);
    let nacc = f.int_bin(IntBinOp::Add, bacc, bi);
    let one2 = f.iconst(1, IntWidth::I64);
    let ni = f.int_bin(IntBinOp::Add, bi, one2);
    f.br(header, vec![nacc, ni]);

    // exit(acc): ret acc
    let eacc = f.add_block_param(exit, I64);
    f.switch_to(exit);
    f.ret(Some(eacc));

    let r = m.finish_func(f);
    let module = m.finish();

    assert_eq!(run_func(&module, r, &[i64v(10)]).ret, Some(i64v(55)));
    assert_eq!(run_func(&module, r, &[i64v(100)]).ret, Some(i64v(5050)));
    assert_eq!(run_func(&module, r, &[i64v(0)]).ret, Some(i64v(0)));
}

#[test]
fn memory_roundtrip() {
    let mut m = ModuleBuilder::new("mem");
    let mut f = m.begin_func("store_load", &[], I64, SecurityLevel::Normal);
    let slot = f.alloca(I64);
    let v = f.iconst(42, IntWidth::I64);
    f.store(slot, v);
    let loaded = f.load(slot, I64);
    f.ret(Some(loaded));
    let r = m.finish_func(f);
    let module = m.finish();

    assert_eq!(run_func(&module, r, &[]).ret, Some(i64v(42)));
}

#[test]
fn host_print_records_trace_and_output() {
    let mut m = ModuleBuilder::new("io");
    let print = m.host_call(
        "print_i64",
        FuncType {
            params: vec![I64],
            ret: VOID,
        },
    );
    let mut f = m.begin_func("main", &[], I64, SecurityLevel::Normal);
    let seven = f.iconst(7, IntWidth::I64);
    f.host_call(print, VOID, vec![seven]);
    let zero = f.iconst(0, IntWidth::I64);
    f.ret(Some(zero));
    let r = m.finish_func(f);
    let module = m.finish();

    let obs = run_func(&module, r, &[]);
    assert_eq!(obs.output_string(), "7\n");
    assert_eq!(obs.trace.len(), 1);
    assert_eq!(obs.trace[0].name, "print_i64");
    assert_eq!(obs.ret, Some(i64v(0)));
}

#[test]
fn recursive_factorial() {
    // fac(n) = if n <= 1 { 1 } else { n * fac(n-1) }
    let mut m = ModuleBuilder::new("fac");
    let fac_ref = m.declare_func();

    let mut f = m.begin_func("fac", &[I64], I64, SecurityLevel::Normal);
    let n = f.params()[0];
    let base = f.new_block();
    let rec = f.new_block();

    let one = f.iconst(1, IntWidth::I64);
    let is_base = f.icmp(CmpOp::Le { signed: true }, n, one);
    f.cond_br(is_base, base, vec![], rec, vec![]);

    f.switch_to(base);
    let one_b = f.iconst(1, IntWidth::I64);
    f.ret(Some(one_b));

    f.switch_to(rec);
    let one_r = f.iconst(1, IntWidth::I64);
    let nm1 = f.int_bin(IntBinOp::Sub, n, one_r);
    let sub = f.call(fac_ref, I64, vec![nm1]).unwrap();
    let prod = f.int_bin(IntBinOp::Mul, n, sub);
    f.ret(Some(prod));

    let r = m.finish_func(f);
    assert_eq!(r, fac_ref);
    let module = m.finish();

    assert_eq!(run_func(&module, r, &[i64v(5)]).ret, Some(i64v(120)));
    assert_eq!(run_func(&module, r, &[i64v(10)]).ret, Some(i64v(3628800)));
}

