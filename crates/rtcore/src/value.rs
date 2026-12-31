//! Runtime values and their arithmetic.
//!
//! Integers live in a `u64` container with an attached width; signedness is a
//! property of the *operation*, not the value. Floats are stored as raw bits
//! so that `f32` and `f64` round-trip exactly and bit-identical comparison
//! against the generated VM is possible. Pointers are byte offsets into the
//! interpreter's flat [`crate::memory::Memory`].
//!
//! Every numeric behaviour here is *defined* (no UB, no panics on bad
//! arithmetic) because this interpreter is the oracle: the generated VM must
//! reproduce these results exactly, including the edge cases.

use unlang_ir::{CmpOp, FloatBinOp, FloatWidth, IntBinOp, IntWidth, Type};

/// The kind of a scalar runtime value: everything needed to (de)serialise a
/// raw `u64` slot/memory word into a typed [`Value`], without carrying the full
/// (boxed) IR [`Type`]. The VM stores values as raw bits and uses `Scalar` to
/// reconstruct typed values at the boundaries that need them (host calls,
/// returns, memory access).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scalar {
    Bool,
    Int(IntWidth),
    Float(FloatWidth),
    Ptr,
}

impl Scalar {
    /// The scalar kind of a type, or `None` for void/aggregate types.
    pub fn from_type(t: &Type) -> Option<Scalar> {
        match t {
            Type::Bool => Some(Scalar::Bool),
            Type::Int(w) => Some(Scalar::Int(*w)),
            Type::Float(w) => Some(Scalar::Float(*w)),
            Type::Ptr(_) | Type::Func(_) => Some(Scalar::Ptr),
            Type::Void | Type::Array(..) | Type::Struct(..) => None,
        }
    }

    /// Bytes occupied in the reference memory layout.
    pub fn byte_len(self) -> u64 {
        match self {
            Scalar::Bool => 1,
            Scalar::Int(w) => w.bytes() as u64,
            Scalar::Float(w) => w.bytes() as u64,
            Scalar::Ptr => 8,
        }
    }

    /// Reconstruct a typed value from raw bits.
    pub fn value_from_bits(self, bits: u64) -> Value {
        match self {
            Scalar::Bool => Value::Bool(bits & 1 != 0),
            Scalar::Int(w) => Value::Int(bits & w.mask(), w),
            Scalar::Float(w) => Value::Float(bits, w),
            Scalar::Ptr => Value::Ptr(bits),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(u64, IntWidth),
    /// Raw bits of an `f32`/`f64`.
    Float(u64, FloatWidth),
    /// Byte offset into VM memory; 0 is null.
    Ptr(u64),
}

impl core::fmt::Debug for Value {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(v, w) => write!(f, "{}_{w:?}", *v as i64),
            Value::Float(bits, FloatWidth::F64) => write!(f, "{}", f64::from_bits(*bits)),
            Value::Float(bits, FloatWidth::F32) => {
                write!(f, "{}", f32::from_bits(*bits as u32))
            }
            Value::Ptr(a) => write!(f, "ptr(0x{a:x})"),
        }
    }
}

impl Value {
    /// Raw bits as a `u64` (masked for ints, address for ptrs, 0/1 for bools).
    pub fn bits(self) -> u64 {
        match self {
            Value::Bool(b) => b as u64,
            Value::Int(v, w) => v & w.mask(),
            Value::Float(b, _) => b,
            Value::Ptr(a) => a,
        }
    }

    pub fn as_bool(self) -> bool {
        match self {
            Value::Bool(b) => b,
            other => other.bits() != 0,
        }
    }

    pub fn as_ptr(self) -> u64 {
        match self {
            Value::Ptr(a) => a,
            other => other.bits(),
        }
    }

    /// The scalar kind a value should be stored as.
    pub fn scalar(self) -> Scalar {
        match self {
            Value::Bool(_) => Scalar::Bool,
            Value::Int(_, w) => Scalar::Int(w),
            Value::Float(_, w) => Scalar::Float(w),
            Value::Ptr(_) => Scalar::Ptr,
        }
    }

    /// The scalar type a value should be stored as (reference memory model).
    pub fn runtime_type(self) -> Type {
        match self {
            Value::Bool(_) => Type::Bool,
            Value::Int(_, w) => Type::Int(w),
            Value::Float(_, w) => Type::Float(w),
            Value::Ptr(_) => Type::ptr(Type::Int(IntWidth::I8)),
        }
    }
}

/// Sign-extend the low `width` bits of `v` to a full `i64`.
pub fn sext(v: u64, width: IntWidth) -> i64 {
    let bits = width.bits();
    if bits == 64 {
        v as i64
    } else {
        let shift = 64 - bits;
        ((v << shift) as i64) >> shift
    }
}

/// Evaluate an integer binary op with defined semantics.
///
/// - division/remainder by zero yields 0 (defined, non-trapping);
/// - shift amounts are taken modulo the operand width.
pub fn int_bin(op: IntBinOp, a: u64, b: u64, w: IntWidth) -> u64 {
    let mask = w.mask();
    let a = a & mask;
    let b = b & mask;
    let bits = w.bits() as u64;
    let out = match op {
        IntBinOp::Add => a.wrapping_add(b),
        IntBinOp::Sub => a.wrapping_sub(b),
        IntBinOp::Mul => a.wrapping_mul(b),
        IntBinOp::UDiv => {
            if b == 0 {
                0
            } else {
                a / b
            }
        }
        IntBinOp::URem => {
            if b == 0 {
                0
            } else {
                a % b
            }
        }
        IntBinOp::SDiv => {
            let (sa, sb) = (sext(a, w), sext(b, w));
            if sb == 0 {
                0
            } else {
                sa.wrapping_div(sb) as u64
            }
        }
        IntBinOp::SRem => {
            let (sa, sb) = (sext(a, w), sext(b, w));
            if sb == 0 {
                0
            } else {
                sa.wrapping_rem(sb) as u64
            }
        }
        IntBinOp::And => a & b,
        IntBinOp::Or => a | b,
        IntBinOp::Xor => a ^ b,
        IntBinOp::Shl => a.wrapping_shl((b % bits) as u32),
        IntBinOp::LShr => a.wrapping_shr((b % bits) as u32),
        IntBinOp::AShr => (sext(a, w) >> (b % bits)) as u64,
    };
    out & mask
}

pub fn int_cmp(op: CmpOp, a: u64, b: u64, w: IntWidth) -> bool {
    let mask = w.mask();
    let (ua, ub) = (a & mask, b & mask);
    match op {
        CmpOp::Eq => ua == ub,
        CmpOp::Ne => ua != ub,
        CmpOp::Lt { signed: false } => ua < ub,
        CmpOp::Le { signed: false } => ua <= ub,
        CmpOp::Gt { signed: false } => ua > ub,
        CmpOp::Ge { signed: false } => ua >= ub,
        CmpOp::Lt { signed: true } => sext(a, w) < sext(b, w),
        CmpOp::Le { signed: true } => sext(a, w) <= sext(b, w),
        CmpOp::Gt { signed: true } => sext(a, w) > sext(b, w),
        CmpOp::Ge { signed: true } => sext(a, w) >= sext(b, w),
    }
}

fn as_f64(bits: u64, w: FloatWidth) -> f64 {
    match w {
        FloatWidth::F64 => f64::from_bits(bits),
        FloatWidth::F32 => f32::from_bits(bits as u32) as f64,
    }
}

fn f64_to_bits(v: f64, w: FloatWidth) -> u64 {
    match w {
        FloatWidth::F64 => v.to_bits(),
        FloatWidth::F32 => (v as f32).to_bits() as u64,
    }
}

pub fn float_bin(op: FloatBinOp, a: u64, b: u64, w: FloatWidth) -> u64 {
    let (x, y) = (as_f64(a, w), as_f64(b, w));
    let r = match op {
        FloatBinOp::Add => x + y,
        FloatBinOp::Sub => x - y,
        FloatBinOp::Mul => x * y,
        FloatBinOp::Div => x / y,
        FloatBinOp::Rem => x % y,
    };
    f64_to_bits(r, w)
}

pub fn float_cmp(op: CmpOp, a: u64, b: u64, w: FloatWidth) -> bool {
    let (x, y) = (as_f64(a, w), as_f64(b, w));
    match op {
        CmpOp::Eq => x == y,
        CmpOp::Ne => x != y,
        CmpOp::Lt { .. } => x < y,
        CmpOp::Le { .. } => x <= y,
        CmpOp::Gt { .. } => x > y,
        CmpOp::Ge { .. } => x >= y,
    }
}

/// Convert an integer value (interpreted per `signed`) to float bits.
pub fn int_to_float(v: u64, from: IntWidth, to: FloatWidth, signed: bool) -> u64 {
    let n = if signed {
        sext(v, from) as f64
    } else {
        (v & from.mask()) as f64
    };
    f64_to_bits(n, to)
}

/// Convert float bits to an integer of `to`, truncating toward zero.
pub fn float_to_int(bits: u64, from: FloatWidth, to: IntWidth, signed: bool) -> u64 {
    let f = as_f64(bits, from).trunc();
    let v = if signed { f as i64 as u64 } else { f as u64 };
    v & to.mask()
}
