//! Differential tests: every generated artifact must match the oracle.

use crate::{lower_module, verify_cases, verify_random, GenOptions};
use unlang_ir::builder::shorthand::{I32, I64, VOID};
use unlang_ir::builder::ModuleBuilder;
use unlang_ir::{CmpOp, FuncRef, FuncType, IntBinOp, IntWidth, Module, SecurityLevel, UnaryOp};
use unlang_vm::{self as vm, ProgramId};
use unlang_rtcore::Value;

fn i64v(v: i64) -> Value {
    Value::Int(v as u64, IntWidth::I64)
}
fn i32v(v: i32) -> Value {
    Value::Int((v as u32) as u64, IntWidth::I32)
}

fn gen(module: &Module) -> vm::Artifact {
    lower_module(module, GenOptions::default())
}

fn assert_verified(report: crate::VerifyReport) {
    assert!(
        report.ok(),
        "verification failed after {} cases: {:#?}",
        report.cases_run,
        report.mismatches
    );
    assert!(report.cases_run > 0);
}

// ---- sample programs ------------------------------------------------------

fn build_add() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("add");
    let mut f = m.begin_func("add", &[I64, I64], I64, SecurityLevel::Normal);
    let p = f.params();
    let s = f.int_bin(IntBinOp::Add, p[0], p[1]);
    f.ret(Some(s));
    let r = m.finish_func(f);
    m.set_entry(r);
    (m.finish(), r)
}

fn build_sum() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("sum");
    let mut f = m.begin_func("sum", &[I64], I64, SecurityLevel::Normal);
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
    f.ret(Some(eacc));
    let r = m.finish_func(f);
    m.set_entry(r);
    (m.finish(), r)
}

fn build_factorial() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("fac");
    let fac = m.declare_func();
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
    let sub = f.call(fac, I64, vec![nm1]).unwrap();
    let prod = f.int_bin(IntBinOp::Mul, n, sub);
    f.ret(Some(prod));
    let r = m.finish_func(f);
    m.set_entry(r);
    (m.finish(), r)
}

fn build_abs() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("abs");
    let mut f = m.begin_func("abs", &[I64], I64, SecurityLevel::Normal);
    let x = f.params()[0];
    let zero = f.iconst(0, IntWidth::I64);
    let isneg = f.icmp(CmpOp::Lt { signed: true }, x, zero);
    let neg = f.unary(UnaryOp::INeg, x);
    let r = f.select(isneg, neg, x);
    f.ret(Some(r));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

/// i32 arithmetic exercising signed div/rem, xor, mul (overflow wrap),
/// unsigned compare and select — all at 32-bit width.
fn build_amix() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("amix");
    let mut f = m.begin_func("amix", &[I32, I32], I32, SecurityLevel::Normal);
    let p = f.params();
    let (a, b) = (p[0], p[1]);
    let q = f.int_bin(IntBinOp::SDiv, a, b);
    let r = f.int_bin(IntBinOp::SRem, a, b);
    let s = f.int_bin(IntBinOp::Add, q, r);
    let t = f.int_bin(IntBinOp::Xor, s, a);
    let u = f.int_bin(IntBinOp::Mul, t, b);
    let c1 = f.icmp(CmpOp::Lt { signed: false }, a, b);
    let pick = f.select(c1, u, s);
    f.ret(Some(pick));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

fn build_mem() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("mem");
    let mut f = m.begin_func("store_load", &[], I64, SecurityLevel::Normal);
    let slot = f.alloca(I64);
    let v = f.iconst(42, IntWidth::I64);
    f.store(slot, v);
    let loaded = f.load(slot, I64);
    f.ret(Some(loaded));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

fn build_io() -> (Module, FuncRef) {
    let mut m = ModuleBuilder::new("io");
    let print = m.host_call(
        "print_i64",
        FuncType {
            params: vec![I64],
            ret: VOID,
        },
    );
    let mut f = m.begin_func("main", &[], I64, SecurityLevel::Normal);
    let a = f.iconst(11, IntWidth::I64);
    f.host_call(print, VOID, vec![a]);
    let b = f.iconst(22, IntWidth::I64);
    f.host_call(print, VOID, vec![b]);
    let z = f.iconst(0, IntWidth::I64);
    f.ret(Some(z));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

// ---- tests ----------------------------------------------------------------

#[test]
fn verify_add() {
    let (m, r) = build_add();
    let a = gen(&m);
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[i64v(20), i64v(22)]).ret, Some(i64v(42)));
    assert_verified(verify_random(&m, &a, r, 300, 1));
}

#[test]
fn verify_abs() {
    let (m, r) = build_abs();
    let a = gen(&m);
    assert_verified(verify_random(&m, &a, r, 300, 2));
}

#[test]
fn verify_amix() {
    let (m, r) = build_amix();
    let a = gen(&m);
    assert_verified(verify_random(&m, &a, r, 500, 3));
}

#[test]
fn verify_sum_loop() {
    let (m, r) = build_sum();
    let a = gen(&m);
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[i64v(100)]).ret, Some(i64v(5050)));
    let cases: Vec<Vec<Value>> = [0i64, 1, 2, 3, 10, 50, 100, 1000, -5]
        .iter()
        .map(|&n| vec![i64v(n)])
        .collect();
    assert_verified(verify_cases(&m, &a, r, &cases));
}

#[test]
fn verify_factorial() {
    let (m, r) = build_factorial();
    let a = gen(&m);
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[i64v(10)]).ret, Some(i64v(3628800)));
    let cases: Vec<Vec<Value>> =
        [0i64, 1, 2, 5, 10, 12, 20].iter().map(|&n| vec![i64v(n)]).collect();
    assert_verified(verify_cases(&m, &a, r, &cases));
}

#[test]
fn verify_mem() {
    let (m, r) = build_mem();
    let a = gen(&m);
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[]).ret, Some(i64v(42)));
    assert_verified(verify_cases(&m, &a, r, &[vec![]]));
}

#[test]
fn verify_io() {
    let (m, r) = build_io();
    let a = gen(&m);
    let obs = vm::observe(&a, ProgramId(r.0), &[]);
    assert_eq!(obs.output, b"11\n22\n");
    assert_eq!(obs.trace.len(), 2);
    assert_verified(verify_cases(&m, &a, r, &[vec![]]));
}

// ---- obfuscation / diversity ---------------------------------------------

fn gen_obf(module: &Module, seed: u64) -> vm::Artifact {
    lower_module(module, GenOptions::production(seed))
}

#[test]
fn obfuscated_programs_still_match_oracle() {
    // Straight-line programs: random inputs.
    let straight: [(fn() -> (Module, FuncRef), u64); 3] =
        [(build_add, 11), (build_abs, 12), (build_amix, 13)];
    for (build, seed) in straight {
        let (m, r) = build();
        let a = gen_obf(&m, seed);
        assert_verified(verify_random(&m, &a, r, 300, seed));
    }

    // Control-flow / recursive programs: bounded explicit cases.
    let (m, r) = build_sum();
    let a = gen_obf(&m, 20);
    let sum_cases: Vec<Vec<Value>> =
        [0i64, 1, 2, 10, 100, 1000, -5].iter().map(|&n| vec![i64v(n)]).collect();
    assert_verified(verify_cases(&m, &a, r, &sum_cases));
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[i64v(100)]).ret, Some(i64v(5050)));

    let (m, r) = build_factorial();
    let a = gen_obf(&m, 21);
    let fac_cases: Vec<Vec<Value>> =
        [0i64, 1, 5, 10, 12].iter().map(|&n| vec![i64v(n)]).collect();
    assert_verified(verify_cases(&m, &a, r, &fac_cases));
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[i64v(10)]).ret, Some(i64v(3628800)));

    // I/O ordering must survive obfuscation.
    let (m, r) = build_io();
    let a = gen_obf(&m, 22);
    assert_eq!(vm::observe(&a, ProgramId(r.0), &[]).output, b"11\n22\n");
    assert_verified(verify_cases(&m, &a, r, &[vec![]]));
}

#[test]
fn different_seeds_produce_distinct_artifacts() {
    let (m, _) = build_sum();
    let a = gen_obf(&m, 1);
    let b = gen_obf(&m, 2);
    let report = crate::compare(&a, &b);
    assert!(
        report.distinct(),
        "two seeds produced structurally identical artifacts: fp {} == {}",
        report.fingerprint_a,
        report.fingerprint_b
    );
}

#[test]
fn obfuscation_adds_structural_noise() {
    // Distractor injection must grow the state/slot counts versus the plain
    // lowering, while behaviour is unchanged (checked above).
    let (m, _) = build_sum();
    let plain = crate::measure(&gen(&m));
    let obf = crate::measure(&gen_obf(&m, 7));
    assert!(
        obf.total_states > plain.total_states,
        "obfuscation did not add states ({} !> {})",
        obf.total_states,
        plain.total_states
    );
    assert!(obf.total_slots > plain.total_slots);
}

#[test]
fn debug_builds_are_reproducible() {
    // Same seed + same source must produce an identical artifact (invariant 15).
    let (m, _) = build_amix();
    let a = gen_obf(&m, 999);
    let b = gen_obf(&m, 999);
    assert_eq!(crate::fingerprint(&a), crate::fingerprint(&b));
}

#[test]
fn amix_i32_edges() {
    // Explicit nasty cases: div-by-zero (defined as 0), INT_MIN / -1 wrap.
    let (m, r) = build_amix();
    let a = gen(&m);
    let cases = vec![
        vec![i32v(i32::MIN), i32v(-1)],
        vec![i32v(10), i32v(0)],
        vec![i32v(-7), i32v(3)],
        vec![i32v(i32::MAX), i32v(2)],
    ];
    assert_verified(verify_cases(&m, &a, r, &cases));
}

// ---- serialization --------------------------------------------------------

#[test]
fn serialized_artifacts_round_trip_byte_stable_and_behaviourally() {
    // Cover the full op vocabulary used by the sample programs, plain and
    // obfuscated, with representative inputs per program.
    let cases: Vec<(fn() -> (Module, FuncRef), bool, u64, Vec<Vec<Value>>)> = vec![
        (build_add, false, 0, vec![vec![i64v(3), i64v(4)], vec![i64v(-9), i64v(2)]]),
        (build_abs, true, 101, vec![vec![i64v(-5)], vec![i64v(7)]]),
        (build_amix, true, 102, vec![vec![i32v(-7), i32v(3)], vec![i32v(10), i32v(0)]]),
        (build_sum, true, 103, vec![vec![i64v(100)], vec![i64v(0)]]),
        (build_factorial, true, 104, vec![vec![i64v(10)], vec![i64v(0)]]),
        (build_mem, true, 105, vec![vec![i64v(42)]]),
        (build_io, true, 106, vec![vec![]]),
    ];

    for (build, obf, seed, inputs) in cases {
        let (m, r) = build();
        let a = if obf { gen_obf(&m, seed) } else { gen(&m) };

        let bytes = vm::encode(&a);
        let decoded = vm::decode(&bytes).expect("decode must succeed");

        // Byte-stable: re-encoding the decoded artifact reproduces the bytes.
        assert_eq!(bytes, vm::encode(&decoded), "re-encode mismatch");

        // Behaviourally identical: same observation on every sample input.
        for input in &inputs {
            let before = vm::observe(&a, ProgramId(r.0), input);
            let after = vm::observe(&decoded, ProgramId(r.0), input);
            assert_eq!(before, after, "decoded artifact diverged on {input:?}");
        }
    }
}

// ---- red-team analysis ----------------------------------------------------

#[test]
fn fold_attack_sees_input_dependent_skeleton() {
    // On both plain and obfuscated builds, the folding attack must find a
    // non-empty input-dependent skeleton (the check genuinely uses its arg),
    // and every reachable state is classified as exactly one of const/essential.
    let (m, _) = build_amix();
    for a in [gen(&m), gen_obf(&m, 7)] {
        let r = crate::fold_entry(&a);
        assert!(r.essential_states > 0, "no input-dependent states found");
        assert_eq!(
            r.constant_states + r.essential_states,
            r.reachable_states,
            "classification must partition reachable states"
        );
        assert!(r.reachable_states <= r.total_states);
    }
}

#[test]
fn obfuscation_grows_both_folder_work_and_input_skeleton() {
    // Obfuscation must add real work under the folding attack, not just states
    // a folder deletes: both the total reachable count and the input-dependent
    // ("essential") skeleton that survives folding must grow. The latter is the
    // payoff of MBA expansion + live-value entanglement — they attach input
    // taint where the plain program had none.
    let (m, _) = build_amix();
    let plain = crate::fold_entry(&gen(&m));
    let obf = crate::fold_entry(&gen_obf(&m, 7));
    assert!(
        obf.reachable_states > plain.reachable_states,
        "obfuscation added no reachable states ({} !> {})",
        obf.reachable_states,
        plain.reachable_states
    );
    assert!(
        obf.essential_states > plain.essential_states,
        "obfuscation did not grow the input-dependent skeleton ({} !> {})",
        obf.essential_states,
        plain.essential_states
    );
}

// ---- MBA-aware crack ------------------------------------------------------

fn build_keycheck() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::{BOOL, I64 as TI64};
    let mut m = ModuleBuilder::new("keycheck");
    let mut f = m.begin_func("check", &[TI64], BOOL, SecurityLevel::Max);
    let x = f.params()[0];
    let k = f.iconst(0x9E37_79B1, IntWidth::I64);
    let a = f.int_bin(IntBinOp::Xor, x, k);
    let add = f.iconst(1337, IntWidth::I64);
    let b = f.int_bin(IntBinOp::Add, a, add);
    let t = f.iconst(1_083_886_743, IntWidth::I64);
    let r = f.icmp(CmpOp::Eq, b, t);
    f.ret(Some(r));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

#[test]
fn mba_crack_recovers_the_secret_across_seeds() {
    // The purpose-built deobfuscator must reverse the full stack regardless of
    // per-build diversity: for every seed it recovers an input the obfuscated
    // artifact itself accepts. (Honest evidence the structural obfuscation is
    // cost-raising only; secrecy needs the seal/key-custody layer.)
    let (m, r) = build_keycheck();
    for seed in [1u64, 7, 0xA5A5, 42, 123_456] {
        let a = gen_obf(&m, seed);
        let res = crate::crack_entry(&a);
        assert!(!res.bailed, "cracker bailed (seed {seed})");
        let x = res.recovered_input.unwrap_or_else(|| panic!("no input recovered (seed {seed})"));
        let obs = vm::observe(&a, ProgramId(r.0), &[i64v(x as i64)]);
        assert_eq!(
            obs.ret,
            Some(Value::Bool(true)),
            "recovered serial {x} not accepted (seed {seed}); predicate was {}",
            res.predicate
        );
    }
}

// ---- secure cells (tamper-evident value protection) -----------------------

const SCELL_NONCE: u64 = 0x00C0_FFEE;

/// `fn(value) -> i64`: secure-store `value` into a 24-byte cell using the
/// runtime root key (the realistic path — the key is never a parameter), then
/// secure-load it back. Must return `value`, and the oracle must agree, proving
/// the emitted one-way gadget is bit-exact even after obfuscation mangles it.
fn build_secure_rooted() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::I64 as TI64;
    use unlang_ir::secure::{emit_secure_load, emit_secure_store, CELL_WORDS};
    use unlang_ir::Type;
    let mut m = ModuleBuilder::new("scell_rooted");
    let mut f = m.begin_func("rooted", &[TI64], TI64, SecurityLevel::Secure);
    let value = f.params()[0];
    let cell = f.alloca(Type::array(TI64, CELL_WORDS));
    emit_secure_store(&mut f, cell, SCELL_NONCE, value);
    let got = emit_secure_load(&mut f, cell, SCELL_NONCE);
    f.ret(Some(got));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

/// `fn(value, attacker_delta) -> i64`: store a secure cell, then XOR
/// `attacker_delta` into the ciphertext word in memory (a simulated
/// memory-editor write), then secure-load. `delta == 0` returns `value`; any
/// nonzero delta avalanches to garbage — with no branch in the load to NOP.
fn build_secure_tamper() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::I64 as TI64;
    use unlang_ir::secure::{emit_secure_load, emit_secure_store, CELL_WORDS};
    use unlang_ir::{IntBinOp as Ibo, Type};
    let mut m = ModuleBuilder::new("scell_tamper");
    let mut f = m.begin_func("tamper", &[TI64, TI64], TI64, SecurityLevel::Secure);
    let p = f.params();
    let (value, delta) = (p[0], p[1]);
    let cell = f.alloca(Type::array(TI64, CELL_WORDS));
    emit_secure_store(&mut f, cell, SCELL_NONCE, value);
    // Simulated tamper: enc_word ^= attacker_delta, in place.
    let zero = f.iconst(0, IntWidth::I64);
    let enc_ptr = f.ptr_offset(cell, zero, 8, TI64);
    let cur = f.load(enc_ptr, TI64);
    let tampered = f.int_bin(Ibo::Xor, cur, delta);
    f.store(enc_ptr, tampered);
    let got = emit_secure_load(&mut f, cell, SCELL_NONCE);
    f.ret(Some(got));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

#[test]
fn secure_cell_round_trips_on_vm_and_oracle() {
    let (m, r) = build_secure_rooted();
    // Concrete: a "coin balance" survives a store/load on both plain & obfuscated.
    for a in [gen(&m), gen_obf(&m, 0x5EC)] {
        let obs = vm::observe(&a, ProgramId(r.0), &[i64v(1000)]);
        assert_eq!(obs.ret, Some(i64v(1000)), "secure cell did not round-trip");
    }
    // The emitted one-way gadget matches the oracle for random values, plain and
    // obfuscated — i.e. it stays bit-exact after mangling.
    let plain = gen(&m);
    assert_verified(verify_random(&m, &plain, r, 400, 0xABC));
    let obf = gen_obf(&m, 0x5EC);
    assert_verified(verify_random(&m, &obf, r, 400, 0xDEF));
}

#[test]
fn secure_cell_binds_to_the_runtime_root_key() {
    use unlang_rtcore::BuiltinHost;
    use unlang_vm::Vm;
    let (m, r) = build_secure_rooted();
    let a = gen_obf(&m, 0x4217);

    // Round-trips under any runtime-supplied 256-bit session key: the cell binds
    // to whatever key the VM holds, which is how a server hands each client its
    // own per-session encoding with no key in the artifact.
    for seed in [0u8, 1, 0x5A, 0xFF] {
        let key = [seed; 32];
        let mut host = BuiltinHost::new();
        let mut vm = Vm::new(&a, &mut host).with_root_key(key);
        let ret = vm.run_typed(ProgramId(r.0), &[i64v(1000)]).unwrap();
        assert_eq!(ret, Some(i64v(1000)), "rooted cell failed under key byte {seed:#x}");
    }
}

#[test]
fn secure_cell_tamper_corrupts_without_a_branch() {
    let (m, r) = build_secure_tamper();
    let a = gen_obf(&m, 0x7A3);
    let val = i64v(1000);

    // No tamper (delta == 0): exact value returned.
    let clean = vm::observe(&a, ProgramId(r.0), &[val, i64v(0)]);
    assert_eq!(clean.ret, Some(val), "clean load must return the value");

    // Any nonzero edit to the stored ciphertext yields something other than the
    // real value (the classic cheat-engine "set coins to 999999" write fails).
    for d in [1i64, 2, 0x100, -1, 999_999, 1 << 40] {
        let obs = vm::observe(&a, ProgramId(r.0), &[val, i64v(d)]);
        assert_ne!(obs.ret, Some(val), "tamper delta {d} slipped through unchanged");
    }

    // And the tampered path stays oracle-consistent across random inputs: the
    // corruption is deterministic data-flow, not undefined behaviour.
    assert_verified(verify_random(&m, &a, r, 300, 0x1357));
}

// ---- `unsafe` escape hatch ------------------------------------------------

/// `(module, unsafe_fn, secure_fn)`. `prefs` is an `unsafe` (escape-hatch)
/// function — the "save a keybind" kind of code that is not security-relevant;
/// `secret` is a `Secure` function in the same module. They let us check that
/// obfuscation is applied per-function: the `unsafe` one is left untouched, the
/// secure one is transformed.
fn build_mixed_security() -> (Module, FuncRef, FuncRef) {
    use unlang_ir::builder::shorthand::I64 as TI64;
    let mut m = ModuleBuilder::new("mixed");

    // unsafe: a trivial, not-security-relevant computation.
    let mut u = m.begin_func("prefs", &[TI64], TI64, SecurityLevel::Unsafe);
    let up = u.params()[0];
    let k = u.iconst(7, IntWidth::I64);
    let us = u.int_bin(IntBinOp::Add, up, k);
    u.ret(Some(us));
    let unsafe_fn = m.finish_func(u);

    // secure: several dependent ops so the diversity passes visibly transform it.
    let mut f = m.begin_func("secret", &[TI64], TI64, SecurityLevel::Secure);
    let p = f.params()[0];
    let c1 = f.iconst(0x1F, IntWidth::I64);
    let a = f.int_bin(IntBinOp::Xor, p, c1);
    let b = f.int_bin(IntBinOp::Mul, a, a);
    let c2 = f.iconst(3, IntWidth::I64);
    let c = f.int_bin(IntBinOp::Add, b, c2);
    let d = f.int_bin(IntBinOp::Sub, c, p);
    f.ret(Some(d));
    let secure_fn = m.finish_func(f);
    m.set_entry(secure_fn);
    (m.finish(), unsafe_fn, secure_fn)
}

#[test]
fn unsafe_functions_are_never_obfuscated() {
    let (m, unsafe_fn, secure_fn) = build_mixed_security();
    // Identical options except `obfuscate`, so any difference is the obfuscator
    // alone (not the debug-name stripping that differs between debug/production).
    let seed = 0x5A17;
    let plain = lower_module(
        &m,
        GenOptions {
            seed,
            debug: false,
            obfuscate: false,
        },
    );
    let obf = lower_module(
        &m,
        GenOptions {
            seed,
            debug: false,
            obfuscate: true,
        },
    );

    // The `unsafe` program is byte-for-byte identical whether or not the build
    // obfuscates: the escape hatch opts out of the whole diversity stack.
    let up = unsafe_fn.0 as usize;
    assert_eq!(
        format!("{:?}", plain.programs[up]),
        format!("{:?}", obf.programs[up]),
        "unsafe function was altered by the obfuscator"
    );

    // The `Secure` program in the same module *is* transformed by obfuscation,
    // proving the gating is per-function, not whole-artifact.
    let sp = secure_fn.0 as usize;
    assert_ne!(
        format!("{:?}", plain.programs[sp]),
        format!("{:?}", obf.programs[sp]),
        "secure function should have been obfuscated"
    );
}

#[test]
fn mixed_security_module_still_matches_oracle() {
    // Correctness is independent of the per-function protection choice.
    let (m, unsafe_fn, secure_fn) = build_mixed_security();
    let a = gen_obf(&m, 0x99);
    assert_verified(verify_random(&m, &a, unsafe_fn, 300, 0x1));
    assert_verified(verify_random(&m, &a, secure_fn, 300, 0x2));
}

// ---- execution-integrity self-check ---------------------------------------

/// Returns `(module, guarded_entry, target)`. `target` is a protected function
/// whose generated code is digested; `guarded` (the entry) returns
/// `(p0 + p1) ^ integrity_delta(target)`. On an intact build the delta is `0`,
/// so the check is transparent; patch `target`'s code in RAM and the delta
/// avalanches into the result with no branch to NOP.
fn build_integrity_guarded() -> (Module, FuncRef, FuncRef) {
    use unlang_ir::builder::shorthand::I64 as TI64;
    let mut m = ModuleBuilder::new("integrity");

    // The protected function. It is never *called* here — only its code is
    // measured — so patching it changes the digest without changing control.
    let mut t = m.begin_func("target", &[TI64], TI64, SecurityLevel::Secure);
    let tp = t.params()[0];
    let k = t.iconst(0x1234, IntWidth::I64);
    let ts = t.int_bin(IntBinOp::Add, tp, k);
    t.ret(Some(ts));
    let target = m.finish_func(t);

    let mut f = m.begin_func("guarded", &[TI64, TI64], TI64, SecurityLevel::Secure);
    let p = f.params();
    let sum = f.int_bin(IntBinOp::Add, p[0], p[1]);
    let delta = f.integrity_delta(target);
    let out = f.int_bin(IntBinOp::Xor, sum, delta);
    f.ret(Some(out));
    let guarded = m.finish_func(f);
    m.set_entry(guarded);
    (m.finish(), guarded, target)
}

#[test]
fn integrity_check_is_transparent_when_code_is_intact() {
    let (m, guarded, _target) = build_integrity_guarded();
    // delta == 0 on an unmodified build, plain and obfuscated: 1000 ^ 337 ... no,
    // 1000 + 337 = 1337, XOR 0 = 1337.
    for a in [gen(&m), gen_obf(&m, 0x11)] {
        let obs = vm::observe(&a, ProgramId(guarded.0), &[i64v(1000), i64v(337)]);
        assert_eq!(
            obs.ret,
            Some(i64v(1337)),
            "intact integrity check must contribute a zero delta"
        );
    }
    // And it matches the oracle (which defines delta == 0) across random inputs,
    // so the self-check preserves differential parity.
    let plain = gen(&m);
    assert_verified(verify_random(&m, &plain, guarded, 300, 0xAAA));
    let obf = gen_obf(&m, 0x22);
    assert_verified(verify_random(&m, &obf, guarded, 300, 0xBBB));
}

#[test]
fn integrity_check_detects_in_memory_code_patch() {
    use unlang_vm::artifact::{Control, NanoOp, State};
    let (m, guarded, target) = build_integrity_guarded();
    let mut a = gen_obf(&m, 0x33);

    let clean = vm::observe(&a, ProgramId(guarded.0), &[i64v(1000), i64v(337)]);
    assert_eq!(clean.ret, Some(i64v(1337)), "baseline must be transparent");

    // Simulate an attacker patching the protected function's code in RAM
    // (inserting a hook / NOP sled). The digest the generator baked in no longer
    // matches the live code, so integrity_delta becomes nonzero and corrupts the
    // guarded result — there is no branch anywhere to disable.
    a.programs[target.0 as usize].states.push(State {
        effect: NanoOp::Nop,
        control: Control::Halt,
    });

    let patched = vm::observe(&a, ProgramId(guarded.0), &[i64v(1000), i64v(337)]);
    assert_ne!(
        patched.ret, clean.ret,
        "in-memory code patch slipped past the integrity self-check"
    );
}

fn hash_ref_test(x: u64) -> u64 {
    let mut h = x ^ 0x9E37_79B9_7F4A_7C15;
    h = h.wrapping_mul(h);
    h ^= h >> 31;
    h = h.wrapping_add(0xBF58_476D_1CE4_E5B9);
    h = h.wrapping_mul(h);
    h ^= h >> 29;
    h.wrapping_add(0x94D0_49BB_1331_11EB)
}

fn build_oneway() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::{BOOL, I64 as TI64};
    const ACCEPT: u64 = 3_735_928_559;
    let mut m = ModuleBuilder::new("oneway");
    let mut f = m.begin_func("check", &[TI64], BOOL, SecurityLevel::Max);
    let x = f.params()[0];
    let c0 = f.iconst(0x9E37_79B9_7F4A_7C15u64 as i64, IntWidth::I64);
    let mut h = f.int_bin(IntBinOp::Xor, x, c0);
    h = f.int_bin(IntBinOp::Mul, h, h);
    let s1 = f.iconst(31, IntWidth::I64);
    let sh1 = f.int_bin(IntBinOp::LShr, h, s1);
    h = f.int_bin(IntBinOp::Xor, h, sh1);
    let c1 = f.iconst(0xBF58_476D_1CE4_E5B9u64 as i64, IntWidth::I64);
    h = f.int_bin(IntBinOp::Add, h, c1);
    h = f.int_bin(IntBinOp::Mul, h, h);
    let s2 = f.iconst(29, IntWidth::I64);
    let sh2 = f.int_bin(IntBinOp::LShr, h, s2);
    h = f.int_bin(IntBinOp::Xor, h, sh2);
    let c2 = f.iconst(0x94D0_49BB_1331_11EBu64 as i64, IntWidth::I64);
    h = f.int_bin(IntBinOp::Add, h, c2);
    let stored = f.iconst(hash_ref_test(ACCEPT) as i64, IntWidth::I64);
    let r = f.icmp(CmpOp::Eq, h, stored);
    f.ret(Some(r));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

#[test]
fn one_way_check_defeats_the_cracker() {
    // The hash-gated check must (a) still accept its secret, and (b) leave the
    // MBA cracker unable to invert it — recovered_input is None though no op
    // was unsupported. This is the countermeasure that beats the solver: the
    // squaring rounds are non-invertible, forcing brute force.
    let (m, r) = build_oneway();
    let a = gen_obf(&m, 0xA5A5);

    // Correctness: the gate accepts its secret.
    let obs = vm::observe(&a, ProgramId(r.0), &[i64v(3_735_928_559)]);
    assert_eq!(obs.ret, Some(Value::Bool(true)));

    // The cracker recovers the predicate but cannot invert it.
    let res = crate::crack_entry(&a);
    assert!(!res.bailed, "cracker bailed instead of failing to invert");
    assert!(
        res.recovered_input.is_none(),
        "one-way gate was invertible: recovered {:?}",
        res.recovered_input
    );
}
