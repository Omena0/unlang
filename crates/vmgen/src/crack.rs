//! Red-team: an automated MBA-aware deobfuscator for single-input programs.
//!
//! This models the *strong* attacker the obfuscation is really up against: not
//! just a constant-folder (see [`crate::analysis`]), but one that knows the
//! mixed-boolean-arithmetic identities and opaque patterns and rewrites them
//! away. It symbolically executes a one-input program, simplifies the returned
//! expression to a canonical form, and — when the predicate is an invertible
//! function of the input — solves for an accepting input.
//!
//! It exists to keep us honest: if this tool recovers the secret in
//! milliseconds, the structural obfuscation is cost-raising only, and real
//! secrecy must come from the key-custody layer ([`unlang_vm::seal`]). Run it
//! after each pass to see what still falls.
//!
//! Scope: 64-bit integer ops and a single symbolic parameter — enough for the
//! keycheck demo. Unsupported ops (memory, calls, floats, multi-input) make it
//! bail rather than lie.

use unlang_ir::IntBinOp;
use unlang_vm::{Artifact, Control, NanoOp, Operand, ProgramId};

/// A symbolic expression over the single input `Var` (all ops are 64-bit).
#[derive(Clone, PartialEq, Eq, Debug)]
enum E {
    Var,
    C(u64),
    Bin(IntBinOp, Box<E>, Box<E>),
    Neg(Box<E>),
    Not(Box<E>),
    /// Boolean (0/1) equality.
    Eq(Box<E>, Box<E>),
}

use E::*;

fn bin(op: IntBinOp, a: E, b: E) -> E {
    Bin(op, Box::new(a), Box::new(b))
}

/// Concrete 64-bit semantics, mirroring rtcore's `int_bin` for I64.
fn ev_bin(op: IntBinOp, a: u64, b: u64) -> u64 {
    match op {
        IntBinOp::Add => a.wrapping_add(b),
        IntBinOp::Sub => a.wrapping_sub(b),
        IntBinOp::Mul => a.wrapping_mul(b),
        IntBinOp::UDiv => a.checked_div(b).unwrap_or(0),
        IntBinOp::URem => a.checked_rem(b).unwrap_or(0),
        IntBinOp::SDiv => {
            let (sa, sb) = (a as i64, b as i64);
            if sb == 0 {
                0
            } else {
                sa.wrapping_div(sb) as u64
            }
        }
        IntBinOp::SRem => {
            let (sa, sb) = (a as i64, b as i64);
            if sb == 0 {
                0
            } else {
                sa.wrapping_rem(sb) as u64
            }
        }
        IntBinOp::And => a & b,
        IntBinOp::Or => a | b,
        IntBinOp::Xor => a ^ b,
        IntBinOp::Shl => a.wrapping_shl((b % 64) as u32),
        IntBinOp::LShr => a.wrapping_shr((b % 64) as u32),
        IntBinOp::AShr => ((a as i64) >> (b % 64)) as u64,
    }
}

/// Evaluate an expression at a concrete input.
fn eval(e: &E, x: u64) -> u64 {
    match e {
        Var => x,
        C(v) => *v,
        Bin(op, a, b) => ev_bin(*op, eval(a, x), eval(b, x)),
        Neg(a) => 0u64.wrapping_sub(eval(a, x)),
        Not(a) => !eval(a, x),
        Eq(a, b) => (eval(a, x) == eval(b, x)) as u64,
    }
}

/// Does `e` mention the input?
fn has_var(e: &E) -> bool {
    match e {
        Var => true,
        C(_) => false,
        Bin(_, a, b) | Eq(a, b) => has_var(a) || has_var(b),
        Neg(a) | Not(a) => has_var(a),
    }
}

/// `e` is provably a single bit (0 or 1): `_ & 1`.
fn is_bit(e: &E) -> bool {
    matches!(e, Bin(IntBinOp::And, a, b)
        if matches!(**a, C(1)) || matches!(**b, C(1)))
}

/// Commutative structural match for and/or/xor operands.
fn comm_match(a1: &E, b1: &E, a2: &E, b2: &E) -> bool {
    (a1 == a2 && b1 == b2) || (a1 == b2 && b1 == a2)
}

/// One bottom-up simplification sweep.
fn step(e: &E) -> E {
    // Simplify children first.
    let e = match e {
        Bin(op, a, b) => bin(*op, step(a), step(b)),
        Neg(a) => Neg(Box::new(step(a))),
        Not(a) => Not(Box::new(step(a))),
        Eq(a, b) => Eq(Box::new(step(a)), Box::new(step(b))),
        leaf => leaf.clone(),
    };

    // Constant folding.
    match &e {
        Bin(op, a, b) => {
            if let (C(x), C(y)) = (a.as_ref(), b.as_ref()) {
                return C(ev_bin(*op, *x, *y));
            }
        }
        Neg(a) => {
            if let C(x) = a.as_ref() {
                return C(0u64.wrapping_sub(*x));
            }
        }
        Not(a) => {
            if let C(x) = a.as_ref() {
                return C(!*x);
            }
        }
        Eq(a, b) => {
            if let (C(x), C(y)) = (a.as_ref(), b.as_ref()) {
                return C((x == y) as u64);
            }
        }
        _ => {}
    }

    // MBA inverse identities and algebraic simplifications.
    if let Bin(op, a, b) = &e {
        let (a, b) = (a.as_ref(), b.as_ref());

        // a|b - a&b  =>  a^b
        if *op == IntBinOp::Sub {
            if let (Bin(IntBinOp::Or, o1, o2), Bin(IntBinOp::And, n1, n2)) = (a, b) {
                if comm_match(o1, o2, n1, n2) {
                    return bin(IntBinOp::Xor, (**o1).clone(), (**o2).clone());
                }
            }
            // a|b - a^b  =>  a&b
            if let (Bin(IntBinOp::Or, o1, o2), Bin(IntBinOp::Xor, x1, x2)) = (a, b) {
                if comm_match(o1, o2, x1, x2) {
                    return bin(IntBinOp::And, (**o1).clone(), (**o2).clone());
                }
            }
            // a^b - ((~a & b) << 1)  =>  a - b
            if let (Bin(IntBinOp::Xor, x1, x2), Bin(IntBinOp::Shl, inner, amt)) = (a, b) {
                if matches!(**amt, C(1)) {
                    if let Bin(IntBinOp::And, na, nb) = inner.as_ref() {
                        if let Not(na_inner) = na.as_ref() {
                            if na_inner.as_ref() == x1.as_ref() && nb.as_ref() == x2.as_ref() {
                                return bin(IntBinOp::Sub, (**x1).clone(), (**x2).clone());
                            }
                        }
                    }
                }
            }
        }

        if *op == IntBinOp::Add {
            // a^b + a&b  =>  a|b
            if let (Bin(IntBinOp::Xor, x1, x2), Bin(IntBinOp::And, n1, n2)) = (a, b) {
                if comm_match(x1, x2, n1, n2) {
                    return bin(IntBinOp::Or, (**x1).clone(), (**x2).clone());
                }
            }
            // a^b + ((a&b) << 1)  =>  a + b
            if let (Bin(IntBinOp::Xor, x1, x2), Bin(IntBinOp::Shl, inner, amt)) = (a, b) {
                if matches!(**amt, C(1)) {
                    if let Bin(IntBinOp::And, n1, n2) = inner.as_ref() {
                        if comm_match(x1, x2, n1, n2) {
                            return bin(IntBinOp::Add, (**x1).clone(), (**x2).clone());
                        }
                    }
                }
            }
        }

        // Opaque zero: b0 * (b0 ^ 1) with b0 a single bit  =>  0
        if *op == IntBinOp::Mul {
            let zero_if = |p: &E, q: &E| {
                is_bit(p) && matches!(q, Bin(IntBinOp::Xor, q1, q2)
                    if (matches!(**q2, C(1)) && q1.as_ref() == p)
                        || (matches!(**q1, C(1)) && q2.as_ref() == p))
            };
            if zero_if(a, b) || zero_if(b, a) {
                return C(0);
            }
        }

        // Neutral/absorbing elements.
        match (op, a, b) {
            (IntBinOp::Add, e2, C(0)) | (IntBinOp::Add, C(0), e2) => return e2.clone(),
            (IntBinOp::Sub, e2, C(0)) => return e2.clone(),
            (IntBinOp::Xor, e2, C(0)) | (IntBinOp::Xor, C(0), e2) => return e2.clone(),
            (IntBinOp::Or, e2, C(0)) | (IntBinOp::Or, C(0), e2) => return e2.clone(),
            (IntBinOp::Mul, e2, C(1)) | (IntBinOp::Mul, C(1), e2) => return e2.clone(),
            (IntBinOp::Mul, _, C(0)) | (IntBinOp::Mul, C(0), _) => return C(0),
            (IntBinOp::And, _, C(0)) | (IntBinOp::And, C(0), _) => return C(0),
            (IntBinOp::Shl, C(0), _) | (IntBinOp::LShr, C(0), _) => return C(0),
            _ => {}
        }
    }

    // Equality recovery from the branchless is-nonzero gate:
    //   (d | -d) >>u 63  ^ 1   =>   Eq(d, 0)
    if let Bin(IntBinOp::Xor, inner, one) = &e {
        if matches!(**one, C(1)) {
            if let Bin(IntBinOp::LShr, shifted, amt) = inner.as_ref() {
                if matches!(**amt, C(63)) {
                    if let Bin(IntBinOp::Or, d1, nd) = shifted.as_ref() {
                        if let Neg(d2) = nd.as_ref() {
                            if d1.as_ref() == d2.as_ref() {
                                return Eq(d1.clone(), Box::new(C(0)));
                            }
                        }
                        // -d | d (other order)
                        if let Neg(d2) = d1.as_ref() {
                            if d2.as_ref() == nd.as_ref() {
                                return Eq(nd.clone(), Box::new(C(0)));
                            }
                        }
                    }
                }
            }
        }
    }

    // Eq(a - b, 0)  =>  Eq(a, b)
    if let Eq(lhs, rhs) = &e {
        if matches!(**rhs, C(0)) {
            if let Bin(IntBinOp::Sub, a, b) = lhs.as_ref() {
                return Eq(a.clone(), b.clone());
            }
        }
    }

    e
}

/// Simplify to a fixpoint.
fn simplify(mut e: E) -> E {
    for _ in 0..64 {
        let next = step(&e);
        if next == e {
            return next;
        }
        e = next;
    }
    e
}

fn known_nonzero(e: &E) -> bool {
    match e {
        C(v) => *v != 0,
        // x | c with c != 0 is always nonzero.
        Bin(IntBinOp::Or, a, b) => {
            matches!(**a, C(c) if c != 0) || matches!(**b, C(c) if c != 0)
        }
        _ => false,
    }
}

/// The outcome of a crack attempt.
#[derive(Clone, Debug)]
pub struct CrackResult {
    /// The recovered, simplified return expression (pretty-printed).
    pub predicate: String,
    /// An input that makes the program return true, if one was solved for.
    pub recovered_input: Option<u64>,
    /// Branches the attacker had to assume one-sided (opaque predicates).
    pub assumed_branches: usize,
    /// Set if an unsupported op forced a bail (the result is best-effort).
    pub bailed: bool,
}

/// Symbolically execute a single-input program and recover its predicate.
pub fn crack(a: &Artifact, pid: ProgramId) -> CrackResult {
    let p = &a.programs[pid.0 as usize];
    let mut slots: Vec<E> = (0..p.n_slots).map(|_| C(0)).collect();
    if let Some(&param) = p.param_slots.first() {
        slots[param as usize] = Var;
    }

    let oe = |o: &Operand, slots: &[E]| -> Option<E> {
        match o {
            Operand::Slot(s) => Some(slots[*s as usize].clone()),
            Operand::Imm(v) => Some(C(*v)),
            // The per-run secret is unknowable to a static attacker: modelling it
            // as an unresolved value is exactly right — a cell bound to it cannot
            // be symbolically folded without running the keyed process.
            Operand::GlobalAddr(_) | Operand::RootKey(_) => None,
        }
    };

    let mut assumed_branches = 0;
    let mut bailed = false;
    let mut cur = p.entry;
    let mut result = C(0);

    // Collapse each written value immediately: the per-op obfuscation noise
    // (MBA expansions, entanglement) folds away at once, keeping intermediate
    // expressions small instead of accumulating into a giant tree.
    macro_rules! set {
        ($dst:expr, $e:expr) => {
            slots[$dst as usize] = simplify($e)
        };
    }

    for _ in 0..(p.states.len() * 4 + 16) {
        let st = &p.states[cur as usize];
        // Apply the effect.
        match &st.effect {
            NanoOp::Nop => {}
            NanoOp::Move { dst, src } => match oe(src, &slots) {
                Some(v) => set!(*dst, v),
                None => bailed = true,
            },
            NanoOp::IntBin { dst, op, a, b, .. } => match (oe(a, &slots), oe(b, &slots)) {
                (Some(x), Some(y)) => set!(*dst, bin(*op, x, y)),
                _ => bailed = true,
            },
            NanoOp::Unary { dst, kind, a } => {
                use unlang_vm::UnaryKind;
                match (kind, oe(a, &slots)) {
                    (UnaryKind::INeg(_), Some(x)) => set!(*dst, Neg(Box::new(x))),
                    (UnaryKind::NotInt(_), Some(x)) => set!(*dst, Not(Box::new(x))),
                    _ => bailed = true,
                }
            }
            NanoOp::ICmp { dst, op, a, b, .. } => {
                use unlang_ir::CmpOp;
                match (op, oe(a, &slots), oe(b, &slots)) {
                    (CmpOp::Eq, Some(x), Some(y)) => set!(*dst, Eq(Box::new(x), Box::new(y))),
                    (CmpOp::Ne, Some(x), Some(y)) => {
                        set!(*dst, bin(IntBinOp::Xor, Eq(Box::new(x), Box::new(y)), C(1)))
                    }
                    _ => bailed = true,
                }
            }
            // Anything else is outside this demo cracker's scope.
            _ => bailed = true,
        }

        // Follow control.
        match &st.control {
            Control::Next(t) => cur = *t,
            Control::Ret(Some(o)) => {
                result = oe(o, &slots).unwrap_or(C(0));
                break;
            }
            Control::Ret(None) | Control::Halt => break,
            Control::Branch { cond, nz, z } => {
                let c = oe(cond, &slots).map(simplify).unwrap_or(C(0));
                if known_nonzero(&c) {
                    cur = *nz;
                } else if matches!(c, C(0)) {
                    cur = *z;
                } else {
                    // Opaque predicate we cannot settle: assume the common
                    // (nz) side, as the obfuscator's always-true branches do.
                    assumed_branches += 1;
                    cur = *nz;
                }
            }
        }
    }

    let simplified = simplify(result);
    let recovered_input = solve(&simplified);
    CrackResult {
        predicate: pretty(&simplified),
        recovered_input,
        assumed_branches,
        bailed,
    }
}

/// Crack the artifact's entry program.
pub fn crack_entry(a: &Artifact) -> CrackResult {
    crack(a, a.entry)
}

/// Solve `Eq(f(Var), const) == true` for Var when f is an invertible chain.
fn solve(e: &E) -> Option<u64> {
    let (lhs, rhs) = match e {
        Eq(a, b) => (a.as_ref(), b.as_ref()),
        _ => return None,
    };
    // Put the Var-bearing side on the left.
    let (mut node, mut target) = match (has_var(lhs), has_var(rhs)) {
        (true, false) => (lhs.clone(), eval(rhs, 0)),
        (false, true) => (rhs.clone(), eval(lhs, 0)),
        _ => return None,
    };

    loop {
        match node {
            Var => return Some(target),
            Neg(a) => {
                target = 0u64.wrapping_sub(target);
                node = *a;
            }
            Not(a) => {
                target = !target;
                node = *a;
            }
            Bin(op, a, b) => {
                let (a, b) = (*a, *b);
                let (var_side, cst, var_on_left) = match (has_var(&a), has_var(&b)) {
                    (true, false) => (a, eval(&b, 0), true),
                    (false, true) => (b, eval(&a, 0), false),
                    _ => return None, // var on both sides or neither: give up
                };
                match op {
                    IntBinOp::Add => target = target.wrapping_sub(cst),
                    IntBinOp::Xor => target ^= cst,
                    IntBinOp::Sub => {
                        if var_on_left {
                            target = target.wrapping_add(cst); // (v - c) = t
                        } else {
                            target = cst.wrapping_sub(target); // (c - v) = t
                        }
                    }
                    IntBinOp::Mul => {
                        let inv = modinv_odd(cst)?;
                        target = target.wrapping_mul(inv);
                    }
                    _ => return None,
                }
                node = var_side;
            }
            _ => return None,
        }
    }
}

/// Modular inverse of an odd number mod 2^64 (Newton's method).
fn modinv_odd(a: u64) -> Option<u64> {
    if a & 1 == 0 {
        return None;
    }
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    Some(x)
}

fn pretty(e: &E) -> String {
    match e {
        Var => "x".to_string(),
        C(v) => v.to_string(),
        Neg(a) => format!("-({})", pretty(a)),
        Not(a) => format!("~({})", pretty(a)),
        Eq(a, b) => format!("({} == {})", pretty(a), pretty(b)),
        Bin(op, a, b) => {
            let sym = match op {
                IntBinOp::Add => "+",
                IntBinOp::Sub => "-",
                IntBinOp::Mul => "*",
                IntBinOp::And => "&",
                IntBinOp::Or => "|",
                IntBinOp::Xor => "^",
                IntBinOp::Shl => "<<",
                IntBinOp::LShr => ">>u",
                IntBinOp::AShr => ">>s",
                IntBinOp::UDiv => "/u",
                IntBinOp::SDiv => "/s",
                IntBinOp::URem => "%u",
                IntBinOp::SRem => "%s",
            };
            format!("({} {} {})", pretty(a), sym, pretty(b))
        }
    }
}
