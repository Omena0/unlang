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
        Some("emit") => {
            let path = args.get(2).cloned().unwrap_or_else(|| {
                eprintln!("usage: unlang emit <outfile> [seed]");
                std::process::exit(2);
            });
            let seed: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0xA5A5);
            emit_check(&path, seed);
        }
        Some("runfile") => {
            let path = args.get(2).cloned();
            let n: Option<i64> = args.get(3).and_then(|s| s.parse().ok());
            match (path, n) {
                (Some(p), Some(n)) => run_file(&p, n),
                _ => {
                    eprintln!("usage: unlang runfile <artifact-file> <serial-as-i64>");
                    std::process::exit(2);
                }
            }
        }
        Some("bench") => {
            let iters: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200);
            bench(iters);
        }
        Some("analyze") => analyze_check(),
        Some("crack") => crack_check(),
        Some("crackhash") => crack_hashcheck(),
        Some("serve") => serve_demo(),
        Some("seal") => {
            let path = args.get(2).cloned();
            let key = args.get(3).and_then(|s| parse_u64(s));
            match (path, key) {
                (Some(p), Some(k)) => seal_check(&p, k),
                _ => {
                    eprintln!("usage: unlang seal <outfile> <key-u64>");
                    std::process::exit(2);
                }
            }
        }
        Some("runsealed") => {
            let path = args.get(2).cloned();
            let key = args.get(3).and_then(|s| parse_u64(s));
            let n: Option<i64> = args.get(4).and_then(|s| s.parse().ok());
            match (path, key, n) {
                (Some(p), Some(k), Some(n)) => run_sealed(&p, k, n),
                _ => {
                    eprintln!("usage: unlang runsealed <file> <key-u64> <serial-i64>");
                    std::process::exit(2);
                }
            }
        }
        Some(other) => {
            eprintln!(
                "unknown subcommand {other:?}; try `demo`, `vm`, `dump`, `check <n>`, \
                 `emit <file> [seed]`, `runfile <file> <n>`, `bench [iters]`, `analyze`, \
                 `crack`, `crackhash`, `serve`, `seal <file> <key>` or \
                 `runsealed <file> <key> <n>`"
            );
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

/// Generate a production keycheck artifact and serialize it to a file — the
/// server-side "compile and ship" step. The file plus the fixed VM is all a
/// client needs.
fn emit_check(path: &str, seed: u64) {
    let (module, _) = build_check();
    let artifact = lower_module(&module, GenOptions::production(seed));
    let bytes = unlang_vm::encode(&artifact);
    if let Err(e) = std::fs::write(path, &bytes) {
        eprintln!("failed to write {path}: {e}");
        std::process::exit(1);
    }
    println!(
        "wrote {path}: {} bytes (seed {seed}, {} states)",
        bytes.len(),
        artifact.meta.total_states,
    );
}

/// Load a serialized artifact from disk and run the check — the client-side
/// "receive and run" step, using only the bytes and the fixed interpreter.
fn run_file(path: &str, n: i64) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read {path}: {e}");
            std::process::exit(1);
        }
    };
    let artifact = match unlang_vm::decode(&bytes) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("not a valid artifact: {e}");
            std::process::exit(1);
        }
    };
    let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(n as u64, IntWidth::I64)]);
    let accepted = matches!(obs.ret, Some(Value::Bool(true)));
    println!(
        "runfile {path} check({n}) = {} (ret {:?})",
        if accepted { "ACCEPTED" } else { "rejected" },
        obs.ret
    );
}

/// Benchmark the server→client pipeline: per-artifact generation+obfuscation,
/// serialized size, and client-side decode+first-run. Validates the startup
/// budget (target: a few seconds of client overhead on a modern machine).
fn bench(iters: u32) {
    use std::time::Instant;

    let (module, _) = build_check();

    // Server side: generate a distinct production artifact each iteration.
    let t0 = Instant::now();
    let mut last = lower_module(&module, GenOptions::production(0));
    for s in 1..iters as u64 {
        last = lower_module(&module, GenOptions::production(s));
    }
    let gen_total = t0.elapsed();

    let bytes = unlang_vm::encode(&last);

    // Serialize timing (separate, on the last artifact repeatedly).
    let t1 = Instant::now();
    for _ in 0..iters {
        let _ = unlang_vm::encode(&last);
    }
    let enc_total = t1.elapsed();

    // Client side: decode + first run each iteration.
    let input = [Value::Int(3_735_928_559u64, IntWidth::I64)];
    let t2 = Instant::now();
    for _ in 0..iters {
        let a = unlang_vm::decode(&bytes).expect("decode");
        let _ = unlang_vm::observe_entry(&a, &input);
    }
    let client_total = t2.elapsed();

    let per = |d: std::time::Duration| d.as_secs_f64() * 1e6 / iters as f64;
    println!("benchmark over {iters} iterations (keycheck, production builds):");
    println!("  server generate+obfuscate : {:8.1} us/artifact", per(gen_total));
    println!("  serialize                 : {:8.1} us/artifact", per(enc_total));
    println!("  client decode+first run   : {:8.1} us/artifact", per(client_total));
    println!("  serialized size           : {} bytes", bytes.len());
    let client_budget = per(client_total) / 1e6;
    println!(
        "  client startup overhead   : {:.3} ms  (budget ~3 s: {})",
        client_budget * 1e3,
        if client_budget < 3.0 { "OK" } else { "OVER" }
    );
}

/// Demonstrate the online-mode server end to end, in-process: assemble a dev
/// server, have a client fetch a sealed artifact, unseal it with the client's
/// custody key and run it — then show a banned client is refused.
fn serve_demo() {
    use unlang_server::{
        sign_quote, BindOnFirstUse, ClientId, CompileProfile, CompileTarget, DevKeyStore, EnvReport,
        FetchRequest, Hwid, KeyStore, MemBanList, MockVendorAttestor, ModuleCompiler, QuotePayload,
        Server,
    };

    const MASTER: u64 = 0xBADC_0FFEE;
    // Shared dev "vendor" key + the measurement the server expects. In production
    // the vendor signature is asymmetric (Intel DCAP / AMD KDS) and this key is
    // never shared with clients.
    const VKEY: [u8; 32] = [0x11; 32];
    const MEAS: [u8; 32] = [0xAB; 32];

    let (module, _) = build_check();
    let server = Server::new(
        Box::new(ModuleCompiler::new().with("keycheck", module)),
        Box::new(DevKeyStore::new(MASTER)),
        Box::new(BindOnFirstUse::new()),
        Box::new(MockVendorAttestor::new(VKEY, vec![MEAS])),
        Box::new(MemBanList::new()),
    );

    // The enclave builds + signs a quote binding the server's nonce, the code
    // measurement, and a client-collected EnvReport. Here we collect the *real*
    // local environment via unlang-guard.
    let build_req = |client: &str, hwid: &str, env: EnvReport| {
        let c = ClientId::new(client);
        let nonce = server.challenge(&c).nonce;
        let payload = QuotePayload {
            nonce,
            measurement: MEAS,
            env,
            hwid: Hwid(hwid.into()),
            platform: "linux-x86_64".into(),
        };
        FetchRequest {
            client: c,
            hwid: Hwid(hwid.into()),
            attestation: sign_quote(&VKEY, &payload),
            target: CompileTarget::named("keycheck"),
        }
    };

    println!("online-mode attestation handshake demo (in-process):\n");

    let local = unlang_guard::scan();
    println!(
        "  this machine: debugger={}, vm={}",
        local.debugger_detected(),
        local.vm_detected()
    );

    // Alice: a genuine enclave with a clean environment -> attested (fast) build.
    let req = build_req("alice", "HW-ALICE", EnvReport::default());
    match server.handle_fetch(&req) {
        Ok(resp) => {
            let profile = match resp.profile {
                CompileProfile::Attested => "attested/fast (un-obfuscated)",
                CompileProfile::Hardened => "hardened (full obfuscation)",
            };
            println!("  alice (clean enclave): served {} bytes, {profile}", resp.sealed.len());
            let key = DevKeyStore::new(MASTER).key_for(&req.client);
            if let Ok(artifact) = unlang_vm::unseal(&resp.sealed, &key) {
                let obs =
                    unlang_vm::observe_entry(&artifact, &[Value::Int(3_735_928_559, IntWidth::I64)]);
                let ok = matches!(obs.ret, Some(Value::Bool(true)));
                println!("    unseals + runs check(0xDEADBEEF): {}", if ok { "ACCEPTED" } else { "WRONG" });
            }
        }
        Err(e) => println!("  alice: refused ({e})"),
    }

    // Bob: no enclave at all -> served the hardened fallback (still gets a key).
    let bob = FetchRequest {
        client: ClientId::new("bob"),
        hwid: Hwid("HW-BOB".into()),
        attestation: unlang_server::Attestation::none(),
        target: CompileTarget::named("keycheck"),
    };
    match server.handle_fetch(&bob) {
        Ok(resp) => println!(
            "  bob (no enclave): served {} bytes, {}",
            resp.sealed.len(),
            if resp.profile == CompileProfile::Hardened { "hardened" } else { "attested" }
        ),
        Err(e) => println!("  bob: refused ({e})"),
    }

    // Mallory: a signed quote that admits a debugger -> denied AND banned, even
    // though the signal is inside the (valid) signature.
    let env_dbg = EnvReport { tracer_pid: Some(31337), ..Default::default() };
    let mal = build_req("mallory", "HW-MAL", env_dbg);
    match server.handle_fetch(&mal) {
        Ok(_) => println!("  mallory (debugger): UNEXPECTEDLY served"),
        Err(e) => println!("  mallory (debugger in signed quote): refused ({e}) -> now banned"),
    }

    println!(
        "\n  sequence: challenge(nonce) -> attest(verify signature + measurement)\n  \
         -> nonce freshness -> env/guard policy (on SIGNED report) -> hwid -> compile\n  \
         -> seal. A genuine attestation earns the fast build; others fall back to\n  \
         the full obfuscation stack. Each step is a swappable trait."
    );
}

// ---- a one-way-function check (defeats the algebraic cracker) --------------
//
// Instead of an invertible `(serial ^ K) + ADD == TARGET`, gate on
// `hash(serial) == STORED`, where `hash` includes squaring rounds. Squaring is
// non-injective and non-invertible as an algebraic chain, so the MBA cracker's
// solver cannot run it backwards — the attacker is pushed to brute force, whose
// cost grows with the input keyspace. (This mixing is NOT a cryptographic hash;
// it defeats symbolic inversion, not a dedicated preimage attack on a small
// keyspace.)

const HASH_ACCEPT: u64 = 3_735_928_559; // 0xDEADBEEF

fn hash_ref(x: u64) -> u64 {
    let mut h = x ^ 0x9E37_79B9_7F4A_7C15;
    h = h.wrapping_mul(h);
    h ^= h >> 31;
    h = h.wrapping_add(0xBF58_476D_1CE4_E5B9);
    h = h.wrapping_mul(h);
    h ^= h >> 29;
    h.wrapping_add(0x94D0_49BB_1331_11EB)
}

fn build_hashcheck() -> (Module, FuncRef) {
    use unlang_ir::builder::shorthand::{BOOL, I64 as TI64};
    let mut m = ModuleBuilder::new("hashcheck");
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

    let stored = f.iconst(hash_ref(HASH_ACCEPT) as i64, IntWidth::I64);
    let r = f.icmp(CmpOp::Eq, h, stored);
    f.ret(Some(r));
    let rf = m.finish_func(f);
    m.set_entry(rf);
    (m.finish(), rf)
}

/// Red-team: run the MBA cracker against the one-way (hash-gated) check, which
/// it should fail to invert — demonstrating the countermeasure.
fn crack_hashcheck() {
    use std::time::Instant;
    use unlang_vmgen::crack_entry;

    let (module, r) = build_hashcheck();
    let artifact = lower_module(&module, GenOptions::production(0xA5A5));

    // Sanity: the gate really accepts its secret.
    let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(HASH_ACCEPT, IntWidth::I64)]);
    let accepts = matches!(obs.ret, Some(Value::Bool(true)));

    let t0 = Instant::now();
    let res = crack_entry(&artifact);
    let elapsed = t0.elapsed();

    println!("MBA-aware crack of the ONE-WAY (hash-gated) check:\n");
    println!("  gate accepts its secret serial : {accepts}");
    println!("  recovered predicate : {}", res.predicate);
    println!("  bailed on unsupported op : {}", res.bailed);
    match res.recovered_input {
        Some(x) => println!("  recovered serial : {x}  (UNEXPECTED — hash was invertible!)"),
        None => println!("  recovered serial : NONE — solver could not invert the hash"),
    }
    println!("\n  time: {:.3} ms", elapsed.as_secs_f64() * 1e3);
    println!(
        "  => squaring rounds make the predicate non-invertible to the algebraic\n     \
         attack; the attacker is forced to brute-force the input space (cheap for\n     \
         this 32-bit demo, infeasible for a real key/password-sized secret)."
    );
    let _ = r;
}

/// Red-team: automatically crack the obfuscated keycheck end to end, recover an
/// accepting serial, and verify it by running the artifact.
fn crack_check() {
    use std::time::Instant;
    use unlang_vmgen::crack_entry;

    let (module, _) = build_check();
    let artifact = lower_module(&module, GenOptions::production(0xA5A5));

    let t0 = Instant::now();
    let r = crack_entry(&artifact);
    let elapsed = t0.elapsed();

    println!("MBA-aware crack of the obfuscated keycheck:\n");
    println!("  recovered predicate : {}", r.predicate);
    println!("  opaque branches assumed one-sided : {}", r.assumed_branches);
    if r.bailed {
        println!("  (bailed on an unsupported op; result is best-effort)");
    }
    match r.recovered_input {
        Some(x) => {
            let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(x, IntWidth::I64)]);
            let ok = matches!(obs.ret, Some(Value::Bool(true)));
            println!("  recovered serial    : {x}  (as i64: {})", x as i64);
            println!("  verified via VM     : {}", if ok { "ACCEPTED" } else { "WRONG" });
        }
        None => println!("  could not invert the predicate automatically"),
    }
    println!("\n  time to crack: {:.3} ms", elapsed.as_secs_f64() * 1e3);
    println!(
        "  => the structural obfuscation is cost-raising only; real secrecy\n     \
         must come from key custody (see `seal`/`runsealed`)."
    );
}

/// Parse a u64 written as decimal or `0x`-prefixed hex.
fn parse_u64(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Seal a production keycheck artifact under a symmetric key — the server step
/// that ships confidential bytes. The blob reveals nothing without the key.
fn seal_check(path: &str, key: u64) {
    let (module, _) = build_check();
    let artifact = lower_module(&module, GenOptions::production(0xA5A5));
    let blob = unlang_vm::seal(&artifact, &unlang_vm::DevKey(key));
    if let Err(e) = std::fs::write(path, &blob) {
        eprintln!("failed to write {path}: {e}");
        std::process::exit(1);
    }
    println!(
        "sealed {path}: {} bytes (ChaCha20-Poly1305 AEAD; key custody is the real guarantee)",
        blob.len()
    );
}

/// Unseal a blob with a key and run the check — the client step. A wrong key
/// fails the integrity check instead of running garbage.
fn run_sealed(path: &str, key: u64, n: i64) {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read {path}: {e}");
            std::process::exit(1);
        }
    };
    let artifact = match unlang_vm::unseal(&blob, &unlang_vm::DevKey(key)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("cannot unseal {path}: {e}");
            std::process::exit(1);
        }
    };
    let obs = unlang_vm::observe_entry(&artifact, &[Value::Int(n as u64, IntWidth::I64)]);
    let accepted = matches!(obs.ret, Some(Value::Bool(true)));
    println!(
        "runsealed {path} check({n}) = {} (ret {:?})",
        if accepted { "ACCEPTED" } else { "rejected" },
        obs.ret
    );
}

/// Red-team: run the cheap folding attack on plain vs. production keycheck and
/// report how much of each a constant-folder collapses.
fn analyze_check() {
    use unlang_vmgen::fold_entry;
    let (module, _) = build_check();

    let plain = lower_module(&module, GenOptions::default());
    let prod = lower_module(&module, GenOptions::production(0xA5A5));

    let pr = fold_entry(&plain);
    let dr = fold_entry(&prod);

    println!("folding attack on the keycheck (attacker's cheapest automated pass):\n");
    let row = |label: &str, r: &unlang_vmgen::FoldReport| {
        println!(
            "  {label:<18} states {:>4}  reachable {:>4}  essential {:>4}  const-noise {:>4} ({:.0}%)  live-branches {}",
            r.total_states,
            r.reachable_states,
            r.essential_states,
            r.constant_states,
            r.noise_fraction() * 100.0,
            r.live_branches,
        );
    };
    row("plain lowering", &pr);
    row("production build", &dr);
    println!(
        "\n  essential states carry the input; const-noise is removed by folding.\n  \
         entangled opaque-zero / input-tainted branches survive as essential —\n  \
         that is the cost a naive folder cannot shed. Recovering the secret still\n  \
         requires MBA simplification of the essential skeleton (or brute force of\n  \
         the small input space)."
    );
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
