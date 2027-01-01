//! Compact, versioned binary serialization for a generated [`Artifact`].
//!
//! The serialized bytes are what a server actually ships to a client; the
//! fixed meta-interpreter deserializes them and runs. The format is
//! hand-rolled (no serde dependency) for two reasons: it keeps the crate
//! dependency-free like the rest of the runtime, and it keeps the on-disk
//! layout fully under our control so a later pass can diversify or encrypt the
//! byte stream per artifact rather than emitting a schema an attacker decodes
//! with a one-liner.
//!
//! Layout: a 4-byte magic `ULA1`, a one-byte format version, then the artifact
//! fields. Integers that are ids/lengths use unsigned LEB128 varints;
//! immediates use varints too. Every enum is a one-byte tag followed by its
//! payload. Adding a new [`NanoOp`]/[`Control`] variant is one new tag arm on
//! each side — the format version bumps only on an incompatible change.

use crate::artifact::{
    Artifact, Control, GenMeta, GlobalInit, NanoOp, Operand, Program, ProgramId, State, UnaryKind,
};
use unlang_ir::{
    CmpOp, FloatBinOp, FloatWidth, FuncType, HostCallDecl, HostCallId, IntBinOp, IntWidth, Type,
};
use unlang_rtcore::Scalar;

const MAGIC: [u8; 4] = *b"ULA1";
const VERSION: u8 = 1;

/// Error raised while decoding an artifact from bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Ran off the end of the buffer.
    UnexpectedEof,
    /// Magic bytes did not match.
    BadMagic,
    /// Format version is not understood by this build.
    BadVersion(u8),
    /// An enum tag was out of range for the named type.
    BadTag(&'static str, u8),
    /// Trailing bytes remained after a full artifact was read.
    TrailingBytes,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::UnexpectedEof => write!(f, "unexpected end of input"),
            DecodeError::BadMagic => write!(f, "bad magic (not an unlang artifact)"),
            DecodeError::BadVersion(v) => write!(f, "unsupported artifact format version {v}"),
            DecodeError::BadTag(ty, t) => write!(f, "invalid tag {t} for {ty}"),
            DecodeError::TrailingBytes => write!(f, "trailing bytes after artifact"),
        }
    }
}

impl std::error::Error for DecodeError {}

// ---- low-level writer/reader ----------------------------------------------

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Writer { buf: Vec::new() }
    }
    fn u8(&mut self, b: u8) {
        self.buf.push(b);
    }
    fn bool(&mut self, b: bool) {
        self.buf.push(b as u8);
    }
    /// Unsigned LEB128.
    fn uvar(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                self.buf.push(byte | 0x80);
            } else {
                self.buf.push(byte);
                break;
            }
        }
    }
    fn bytes(&mut self, b: &[u8]) {
        self.uvar(b.len() as u64);
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }
    fn bool(&mut self) -> Result<bool, DecodeError> {
        Ok(self.u8()? != 0)
    }
    fn uvar(&mut self) -> Result<u64, DecodeError> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return Err(DecodeError::BadTag("uvar", byte));
            }
        }
        Ok(result)
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(self.uvar()? as u32)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::UnexpectedEof)?;
        let slice = self.buf.get(self.pos..end).ok_or(DecodeError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, DecodeError> {
        let n = self.uvar()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String, DecodeError> {
        let b = self.bytes()?;
        String::from_utf8(b).map_err(|_| DecodeError::BadTag("utf8", 0))
    }
    fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }
}

// ---- generic helpers ------------------------------------------------------

fn enc_vec<T>(w: &mut Writer, xs: &[T], mut f: impl FnMut(&mut Writer, &T)) {
    w.uvar(xs.len() as u64);
    for x in xs {
        f(w, x);
    }
}

fn dec_vec<T>(
    r: &mut Reader,
    mut f: impl FnMut(&mut Reader) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let n = r.uvar()? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(f(r)?);
    }
    Ok(out)
}

fn enc_opt<T>(w: &mut Writer, x: &Option<T>, mut f: impl FnMut(&mut Writer, &T)) {
    match x {
        Some(v) => {
            w.u8(1);
            f(w, v);
        }
        None => w.u8(0),
    }
}

fn dec_opt<T>(
    r: &mut Reader,
    mut f: impl FnMut(&mut Reader) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(f(r)?)),
        t => Err(DecodeError::BadTag("Option", t)),
    }
}

// ---- small enums ----------------------------------------------------------

fn enc_iw(w: &mut Writer, iw: IntWidth) {
    w.u8(match iw {
        IntWidth::I8 => 0,
        IntWidth::I16 => 1,
        IntWidth::I32 => 2,
        IntWidth::I64 => 3,
    });
}
fn dec_iw(r: &mut Reader) -> Result<IntWidth, DecodeError> {
    Ok(match r.u8()? {
        0 => IntWidth::I8,
        1 => IntWidth::I16,
        2 => IntWidth::I32,
        3 => IntWidth::I64,
        t => return Err(DecodeError::BadTag("IntWidth", t)),
    })
}

fn enc_fw(w: &mut Writer, fw: FloatWidth) {
    w.u8(match fw {
        FloatWidth::F32 => 0,
        FloatWidth::F64 => 1,
    });
}
fn dec_fw(r: &mut Reader) -> Result<FloatWidth, DecodeError> {
    Ok(match r.u8()? {
        0 => FloatWidth::F32,
        1 => FloatWidth::F64,
        t => return Err(DecodeError::BadTag("FloatWidth", t)),
    })
}

fn enc_scalar(w: &mut Writer, s: Scalar) {
    match s {
        Scalar::Bool => w.u8(0),
        Scalar::Int(iw) => {
            w.u8(1);
            enc_iw(w, iw);
        }
        Scalar::Float(fw) => {
            w.u8(2);
            enc_fw(w, fw);
        }
        Scalar::Ptr => w.u8(3),
    }
}
fn dec_scalar(r: &mut Reader) -> Result<Scalar, DecodeError> {
    Ok(match r.u8()? {
        0 => Scalar::Bool,
        1 => Scalar::Int(dec_iw(r)?),
        2 => Scalar::Float(dec_fw(r)?),
        3 => Scalar::Ptr,
        t => return Err(DecodeError::BadTag("Scalar", t)),
    })
}

fn enc_ibop(w: &mut Writer, op: IntBinOp) {
    w.u8(match op {
        IntBinOp::Add => 0,
        IntBinOp::Sub => 1,
        IntBinOp::Mul => 2,
        IntBinOp::UDiv => 3,
        IntBinOp::SDiv => 4,
        IntBinOp::URem => 5,
        IntBinOp::SRem => 6,
        IntBinOp::And => 7,
        IntBinOp::Or => 8,
        IntBinOp::Xor => 9,
        IntBinOp::Shl => 10,
        IntBinOp::LShr => 11,
        IntBinOp::AShr => 12,
    });
}
fn dec_ibop(r: &mut Reader) -> Result<IntBinOp, DecodeError> {
    Ok(match r.u8()? {
        0 => IntBinOp::Add,
        1 => IntBinOp::Sub,
        2 => IntBinOp::Mul,
        3 => IntBinOp::UDiv,
        4 => IntBinOp::SDiv,
        5 => IntBinOp::URem,
        6 => IntBinOp::SRem,
        7 => IntBinOp::And,
        8 => IntBinOp::Or,
        9 => IntBinOp::Xor,
        10 => IntBinOp::Shl,
        11 => IntBinOp::LShr,
        12 => IntBinOp::AShr,
        t => return Err(DecodeError::BadTag("IntBinOp", t)),
    })
}

fn enc_fbop(w: &mut Writer, op: FloatBinOp) {
    w.u8(match op {
        FloatBinOp::Add => 0,
        FloatBinOp::Sub => 1,
        FloatBinOp::Mul => 2,
        FloatBinOp::Div => 3,
        FloatBinOp::Rem => 4,
    });
}
fn dec_fbop(r: &mut Reader) -> Result<FloatBinOp, DecodeError> {
    Ok(match r.u8()? {
        0 => FloatBinOp::Add,
        1 => FloatBinOp::Sub,
        2 => FloatBinOp::Mul,
        3 => FloatBinOp::Div,
        4 => FloatBinOp::Rem,
        t => return Err(DecodeError::BadTag("FloatBinOp", t)),
    })
}

fn enc_cmp(w: &mut Writer, op: CmpOp) {
    match op {
        CmpOp::Eq => w.u8(0),
        CmpOp::Ne => w.u8(1),
        CmpOp::Lt { signed } => {
            w.u8(2);
            w.bool(signed);
        }
        CmpOp::Le { signed } => {
            w.u8(3);
            w.bool(signed);
        }
        CmpOp::Gt { signed } => {
            w.u8(4);
            w.bool(signed);
        }
        CmpOp::Ge { signed } => {
            w.u8(5);
            w.bool(signed);
        }
    }
}
fn dec_cmp(r: &mut Reader) -> Result<CmpOp, DecodeError> {
    Ok(match r.u8()? {
        0 => CmpOp::Eq,
        1 => CmpOp::Ne,
        2 => CmpOp::Lt { signed: r.bool()? },
        3 => CmpOp::Le { signed: r.bool()? },
        4 => CmpOp::Gt { signed: r.bool()? },
        5 => CmpOp::Ge { signed: r.bool()? },
        t => return Err(DecodeError::BadTag("CmpOp", t)),
    })
}

fn enc_unary(w: &mut Writer, k: UnaryKind) {
    match k {
        UnaryKind::INeg(iw) => {
            w.u8(0);
            enc_iw(w, iw);
        }
        UnaryKind::FNeg(fw) => {
            w.u8(1);
            enc_fw(w, fw);
        }
        UnaryKind::NotInt(iw) => {
            w.u8(2);
            enc_iw(w, iw);
        }
        UnaryKind::NotBool => w.u8(3),
        UnaryKind::Trunc { to } => {
            w.u8(4);
            enc_iw(w, to);
        }
        UnaryKind::ZExt { from } => {
            w.u8(5);
            enc_iw(w, from);
        }
        UnaryKind::SExt { from, to } => {
            w.u8(6);
            enc_iw(w, from);
            enc_iw(w, to);
        }
        UnaryKind::IntToFloat { from, to, signed } => {
            w.u8(7);
            enc_iw(w, from);
            enc_fw(w, to);
            w.bool(signed);
        }
        UnaryKind::FloatToInt { from, to, signed } => {
            w.u8(8);
            enc_fw(w, from);
            enc_iw(w, to);
            w.bool(signed);
        }
    }
}
fn dec_unary(r: &mut Reader) -> Result<UnaryKind, DecodeError> {
    Ok(match r.u8()? {
        0 => UnaryKind::INeg(dec_iw(r)?),
        1 => UnaryKind::FNeg(dec_fw(r)?),
        2 => UnaryKind::NotInt(dec_iw(r)?),
        3 => UnaryKind::NotBool,
        4 => UnaryKind::Trunc { to: dec_iw(r)? },
        5 => UnaryKind::ZExt { from: dec_iw(r)? },
        6 => UnaryKind::SExt {
            from: dec_iw(r)?,
            to: dec_iw(r)?,
        },
        7 => UnaryKind::IntToFloat {
            from: dec_iw(r)?,
            to: dec_fw(r)?,
            signed: r.bool()?,
        },
        8 => UnaryKind::FloatToInt {
            from: dec_fw(r)?,
            to: dec_iw(r)?,
            signed: r.bool()?,
        },
        t => return Err(DecodeError::BadTag("UnaryKind", t)),
    })
}

// ---- Type (recursive) -----------------------------------------------------

fn enc_type(w: &mut Writer, t: &Type) {
    match t {
        Type::Void => w.u8(0),
        Type::Bool => w.u8(1),
        Type::Int(iw) => {
            w.u8(2);
            enc_iw(w, *iw);
        }
        Type::Float(fw) => {
            w.u8(3);
            enc_fw(w, *fw);
        }
        Type::Ptr(inner) => {
            w.u8(4);
            enc_type(w, inner);
        }
        Type::Array(inner, n) => {
            w.u8(5);
            enc_type(w, inner);
            w.uvar(*n);
        }
        Type::Struct(fields) => {
            w.u8(6);
            enc_vec(w, fields, enc_type);
        }
        Type::Func(ft) => {
            w.u8(7);
            enc_functype(w, ft);
        }
    }
}
fn dec_type(r: &mut Reader) -> Result<Type, DecodeError> {
    Ok(match r.u8()? {
        0 => Type::Void,
        1 => Type::Bool,
        2 => Type::Int(dec_iw(r)?),
        3 => Type::Float(dec_fw(r)?),
        4 => Type::Ptr(Box::new(dec_type(r)?)),
        5 => Type::Array(Box::new(dec_type(r)?), r.uvar()?),
        6 => Type::Struct(dec_vec(r, dec_type)?),
        7 => Type::Func(Box::new(dec_functype(r)?)),
        t => return Err(DecodeError::BadTag("Type", t)),
    })
}

fn enc_functype(w: &mut Writer, ft: &FuncType) {
    enc_vec(w, &ft.params, enc_type);
    enc_type(w, &ft.ret);
}
fn dec_functype(r: &mut Reader) -> Result<FuncType, DecodeError> {
    Ok(FuncType {
        params: dec_vec(r, dec_type)?,
        ret: dec_type(r)?,
    })
}

// ---- Operand / Control / NanoOp -------------------------------------------

fn enc_operand(w: &mut Writer, o: &Operand) {
    match o {
        Operand::Slot(s) => {
            w.u8(0);
            w.uvar(*s as u64);
        }
        Operand::Imm(v) => {
            w.u8(1);
            w.uvar(*v);
        }
        Operand::GlobalAddr(g) => {
            w.u8(2);
            w.uvar(*g as u64);
        }
        Operand::RootKey(word) => {
            w.u8(3);
            w.u8(*word);
        }
    }
}
fn dec_operand(r: &mut Reader) -> Result<Operand, DecodeError> {
    Ok(match r.u8()? {
        0 => Operand::Slot(r.u32()?),
        1 => Operand::Imm(r.uvar()?),
        2 => Operand::GlobalAddr(r.u32()?),
        3 => Operand::RootKey(r.u8()?),
        t => return Err(DecodeError::BadTag("Operand", t)),
    })
}

fn enc_control(w: &mut Writer, c: &Control) {
    match c {
        Control::Next(s) => {
            w.u8(0);
            w.uvar(*s as u64);
        }
        Control::Branch { cond, nz, z } => {
            w.u8(1);
            enc_operand(w, cond);
            w.uvar(*nz as u64);
            w.uvar(*z as u64);
        }
        Control::Ret(v) => {
            w.u8(2);
            enc_opt(w, v, enc_operand);
        }
        Control::Halt => w.u8(3),
    }
}
fn dec_control(r: &mut Reader) -> Result<Control, DecodeError> {
    Ok(match r.u8()? {
        0 => Control::Next(r.u32()?),
        1 => Control::Branch {
            cond: dec_operand(r)?,
            nz: r.u32()?,
            z: r.u32()?,
        },
        2 => Control::Ret(dec_opt(r, dec_operand)?),
        3 => Control::Halt,
        t => return Err(DecodeError::BadTag("Control", t)),
    })
}

fn enc_nanoop(w: &mut Writer, n: &NanoOp) {
    match n {
        NanoOp::Nop => w.u8(0),
        NanoOp::Move { dst, src } => {
            w.u8(1);
            w.uvar(*dst as u64);
            enc_operand(w, src);
        }
        NanoOp::IntBin { dst, op, width, a, b } => {
            w.u8(2);
            w.uvar(*dst as u64);
            enc_ibop(w, *op);
            enc_iw(w, *width);
            enc_operand(w, a);
            enc_operand(w, b);
        }
        NanoOp::FloatBin { dst, op, width, a, b } => {
            w.u8(3);
            w.uvar(*dst as u64);
            enc_fbop(w, *op);
            enc_fw(w, *width);
            enc_operand(w, a);
            enc_operand(w, b);
        }
        NanoOp::ICmp { dst, op, width, a, b } => {
            w.u8(4);
            w.uvar(*dst as u64);
            enc_cmp(w, *op);
            enc_iw(w, *width);
            enc_operand(w, a);
            enc_operand(w, b);
        }
        NanoOp::FCmp { dst, op, width, a, b } => {
            w.u8(5);
            w.uvar(*dst as u64);
            enc_cmp(w, *op);
            enc_fw(w, *width);
            enc_operand(w, a);
            enc_operand(w, b);
        }
        NanoOp::Unary { dst, kind, a } => {
            w.u8(6);
            w.uvar(*dst as u64);
            enc_unary(w, *kind);
            enc_operand(w, a);
        }
        NanoOp::Select { dst, cond, a, b } => {
            w.u8(7);
            w.uvar(*dst as u64);
            enc_operand(w, cond);
            enc_operand(w, a);
            enc_operand(w, b);
        }
        NanoOp::Alloca { dst, size } => {
            w.u8(8);
            w.uvar(*dst as u64);
            w.uvar(*size);
        }
        NanoOp::Load { dst, addr, kind } => {
            w.u8(9);
            w.uvar(*dst as u64);
            enc_operand(w, addr);
            enc_scalar(w, *kind);
        }
        NanoOp::Store { addr, value, kind } => {
            w.u8(10);
            enc_operand(w, addr);
            enc_operand(w, value);
            enc_scalar(w, *kind);
        }
        NanoOp::PtrOffset {
            dst,
            base,
            index,
            stride,
            index_width,
        } => {
            w.u8(11);
            w.uvar(*dst as u64);
            enc_operand(w, base);
            enc_operand(w, index);
            w.uvar(*stride);
            enc_iw(w, *index_width);
        }
        NanoOp::Call { dst, callee, args } => {
            w.u8(12);
            enc_opt(w, dst, |w, d| w.uvar(*d as u64));
            w.uvar(callee.0 as u64);
            enc_vec(w, args, enc_operand);
        }
        NanoOp::HostCall { dst, host, args } => {
            w.u8(13);
            enc_opt(w, dst, |w, d| w.uvar(*d as u64));
            w.uvar(host.0 as u64);
            enc_vec(w, args, |w, (o, s)| {
                enc_operand(w, o);
                enc_scalar(w, *s);
            });
        }
        NanoOp::IntegrityDelta {
            dst,
            program,
            expected,
        } => {
            w.u8(14);
            w.uvar(*dst as u64);
            w.uvar(program.0 as u64);
            w.uvar(*expected);
        }
    }
}
fn dec_nanoop(r: &mut Reader) -> Result<NanoOp, DecodeError> {
    Ok(match r.u8()? {
        0 => NanoOp::Nop,
        1 => NanoOp::Move {
            dst: r.u32()?,
            src: dec_operand(r)?,
        },
        2 => NanoOp::IntBin {
            dst: r.u32()?,
            op: dec_ibop(r)?,
            width: dec_iw(r)?,
            a: dec_operand(r)?,
            b: dec_operand(r)?,
        },
        3 => NanoOp::FloatBin {
            dst: r.u32()?,
            op: dec_fbop(r)?,
            width: dec_fw(r)?,
            a: dec_operand(r)?,
            b: dec_operand(r)?,
        },
        4 => NanoOp::ICmp {
            dst: r.u32()?,
            op: dec_cmp(r)?,
            width: dec_iw(r)?,
            a: dec_operand(r)?,
            b: dec_operand(r)?,
        },
        5 => NanoOp::FCmp {
            dst: r.u32()?,
            op: dec_cmp(r)?,
            width: dec_fw(r)?,
            a: dec_operand(r)?,
            b: dec_operand(r)?,
        },
        6 => NanoOp::Unary {
            dst: r.u32()?,
            kind: dec_unary(r)?,
            a: dec_operand(r)?,
        },
        7 => NanoOp::Select {
            dst: r.u32()?,
            cond: dec_operand(r)?,
            a: dec_operand(r)?,
            b: dec_operand(r)?,
        },
        8 => NanoOp::Alloca {
            dst: r.u32()?,
            size: r.uvar()?,
        },
        9 => NanoOp::Load {
            dst: r.u32()?,
            addr: dec_operand(r)?,
            kind: dec_scalar(r)?,
        },
        10 => NanoOp::Store {
            addr: dec_operand(r)?,
            value: dec_operand(r)?,
            kind: dec_scalar(r)?,
        },
        11 => NanoOp::PtrOffset {
            dst: r.u32()?,
            base: dec_operand(r)?,
            index: dec_operand(r)?,
            stride: r.uvar()?,
            index_width: dec_iw(r)?,
        },
        12 => NanoOp::Call {
            dst: dec_opt(r, |r| r.u32())?,
            callee: ProgramId(r.u32()?),
            args: dec_vec(r, dec_operand)?,
        },
        13 => NanoOp::HostCall {
            dst: dec_opt(r, |r| r.u32())?,
            host: HostCallId(r.u32()?),
            args: dec_vec(r, |r| Ok((dec_operand(r)?, dec_scalar(r)?)))?,
        },
        14 => NanoOp::IntegrityDelta {
            dst: r.u32()?,
            program: ProgramId(r.u32()?),
            expected: r.uvar()?,
        },
        t => return Err(DecodeError::BadTag("NanoOp", t)),
    })
}

// ---- State / Program / globals / meta / artifact --------------------------

fn enc_state(w: &mut Writer, s: &State) {
    enc_nanoop(w, &s.effect);
    enc_control(w, &s.control);
}
fn dec_state(r: &mut Reader) -> Result<State, DecodeError> {
    Ok(State {
        effect: dec_nanoop(r)?,
        control: dec_control(r)?,
    })
}

fn enc_program(w: &mut Writer, p: &Program) {
    enc_opt(w, &p.debug_name, |w, s| w.str(s));
    w.uvar(p.n_slots as u64);
    enc_vec(w, &p.param_slots, |w, s| w.uvar(*s as u64));
    enc_opt(w, &p.ret, |w, s| enc_scalar(w, *s));
    w.uvar(p.entry as u64);
    enc_vec(w, &p.states, enc_state);
}
fn dec_program(r: &mut Reader) -> Result<Program, DecodeError> {
    Ok(Program {
        debug_name: dec_opt(r, |r| r.str())?,
        n_slots: r.u32()?,
        param_slots: dec_vec(r, |r| r.u32())?,
        ret: dec_opt(r, dec_scalar)?,
        entry: r.u32()?,
        states: dec_vec(r, dec_state)?,
    })
}

fn enc_global(w: &mut Writer, g: &GlobalInit) {
    w.uvar(g.size);
    enc_opt(w, &g.init, |w, b| w.bytes(b));
}
fn dec_global(r: &mut Reader) -> Result<GlobalInit, DecodeError> {
    Ok(GlobalInit {
        size: r.uvar()?,
        init: dec_opt(r, |r| r.bytes())?,
    })
}

fn enc_hostdecl(w: &mut Writer, h: &HostCallDecl) {
    w.str(&h.name);
    enc_functype(w, &h.ty);
}
fn dec_hostdecl(r: &mut Reader) -> Result<HostCallDecl, DecodeError> {
    Ok(HostCallDecl {
        name: r.str()?,
        ty: dec_functype(r)?,
    })
}

fn enc_meta(w: &mut Writer, m: &GenMeta) {
    w.uvar(m.seed);
    w.bool(m.debug);
    w.uvar(m.program_count as u64);
    w.uvar(m.total_states);
}
fn dec_meta(r: &mut Reader) -> Result<GenMeta, DecodeError> {
    Ok(GenMeta {
        seed: r.uvar()?,
        debug: r.bool()?,
        program_count: r.u32()?,
        total_states: r.uvar()?,
    })
}

/// Serialize an artifact to a self-describing byte vector.
pub fn encode(a: &Artifact) -> Vec<u8> {
    let mut w = Writer::new();
    w.buf.extend_from_slice(&MAGIC);
    w.u8(VERSION);
    enc_vec(&mut w, &a.programs, enc_program);
    w.uvar(a.entry.0 as u64);
    enc_vec(&mut w, &a.globals, enc_global);
    enc_vec(&mut w, &a.host_calls, enc_hostdecl);
    enc_meta(&mut w, &a.meta);
    w.buf
}

/// Deserialize an artifact produced by [`encode`].
pub fn decode(bytes: &[u8]) -> Result<Artifact, DecodeError> {
    let mut r = Reader::new(bytes);
    if r.take(4)? != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let v = r.u8()?;
    if v != VERSION {
        return Err(DecodeError::BadVersion(v));
    }
    let programs = dec_vec(&mut r, dec_program)?;
    let entry = ProgramId(r.u32()?);
    let globals = dec_vec(&mut r, dec_global)?;
    let host_calls = dec_vec(&mut r, dec_hostdecl)?;
    let meta = dec_meta(&mut r)?;
    if !r.at_end() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(Artifact {
        programs,
        entry,
        globals,
        host_calls,
        meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_artifact() -> Artifact {
        // A one-program artifact: ret = p0 + 7, exercising a Move-imm, an
        // IntBin, a param slot, a Ret operand and metadata.
        let states = vec![
            State {
                effect: NanoOp::Move {
                    dst: 1,
                    src: Operand::Imm(7),
                },
                control: Control::Next(1),
            },
            State {
                effect: NanoOp::IntBin {
                    dst: 2,
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    a: Operand::Slot(0),
                    b: Operand::Slot(1),
                },
                control: Control::Ret(Some(Operand::Slot(2))),
            },
        ];
        Artifact {
            programs: vec![Program {
                debug_name: Some("add7".to_string()),
                n_slots: 3,
                param_slots: vec![0],
                ret: Some(Scalar::Int(IntWidth::I64)),
                entry: 0,
                states,
            }],
            entry: ProgramId(0),
            globals: vec![GlobalInit {
                size: 8,
                init: Some(vec![1, 2, 3, 4]),
            }],
            host_calls: vec![HostCallDecl {
                name: "print_i64".to_string(),
                ty: FuncType {
                    params: vec![Type::Int(IntWidth::I64)],
                    ret: Type::Void,
                },
            }],
            meta: GenMeta {
                seed: 0xDEADBEEF,
                debug: true,
                program_count: 1,
                total_states: 2,
            },
        }
    }

    #[test]
    fn round_trip_is_byte_stable() {
        let a = tiny_artifact();
        let bytes = encode(&a);
        let b = decode(&bytes).expect("decode");
        let bytes2 = encode(&b);
        assert_eq!(bytes, bytes2, "re-encode must be identical");
    }

    #[test]
    fn header_is_present() {
        let bytes = encode(&tiny_artifact());
        assert_eq!(&bytes[..4], b"ULA1");
        assert_eq!(bytes[4], VERSION);
    }

    #[test]
    fn bad_magic_is_rejected() {
        assert_eq!(decode(b"XXXX\x01").unwrap_err(), DecodeError::BadMagic);
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut bytes = encode(&tiny_artifact());
        bytes.push(0);
        assert_eq!(decode(&bytes).unwrap_err(), DecodeError::TrailingBytes);
    }

    #[test]
    fn truncation_is_rejected() {
        let bytes = encode(&tiny_artifact());
        // Drop the last byte: must not panic, must error.
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    }
}
