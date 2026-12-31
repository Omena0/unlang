//! The IR type system.
//!
//! Intentionally small for v1 (fixed-width ints, bool, float, pointers,
//! aggregates, functions) but shaped to grow: adding a variant here is
//! additive, and the generator/interpreter match exhaustively so new types
//! surface as compile errors rather than silent miscompiles.

use core::fmt;

/// Bit width of an integer type.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntWidth {
    I8,
    I16,
    I32,
    I64,
}

impl IntWidth {
    #[inline]
    pub fn bits(self) -> u32 {
        match self {
            IntWidth::I8 => 8,
            IntWidth::I16 => 16,
            IntWidth::I32 => 32,
            IntWidth::I64 => 64,
        }
    }

    #[inline]
    pub fn bytes(self) -> u32 {
        self.bits() / 8
    }

    /// Mask of the valid bits for this width, in a 64-bit container.
    #[inline]
    pub fn mask(self) -> u64 {
        match self {
            IntWidth::I64 => u64::MAX,
            w => (1u64 << w.bits()) - 1,
        }
    }
}

impl fmt::Debug for IntWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "i{}", self.bits())
    }
}

/// Bit width of a floating-point type.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatWidth {
    F32,
    F64,
}

impl FloatWidth {
    #[inline]
    pub fn bytes(self) -> u32 {
        match self {
            FloatWidth::F32 => 4,
            FloatWidth::F64 => 8,
        }
    }
}

impl fmt::Debug for FloatWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FloatWidth::F32 => write!(f, "f32"),
            FloatWidth::F64 => write!(f, "f64"),
        }
    }
}

/// An IR type.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Type {
    /// No value. Result type of effectful ops that return nothing.
    Void,
    /// Single-bit boolean.
    Bool,
    Int(IntWidth),
    Float(FloatWidth),
    /// A pointer into VM memory to a value of the given type.
    Ptr(Box<Type>),
    /// Fixed-length homogeneous array.
    Array(Box<Type>, u64),
    /// Heterogeneous aggregate (also used to model strings as `[i8]`-backed
    /// structs later).
    Struct(Vec<Type>),
    /// First-class function pointer.
    Func(Box<FuncType>),
}

impl Type {
    pub fn ptr(inner: Type) -> Type {
        Type::Ptr(Box::new(inner))
    }
    pub fn array(inner: Type, len: u64) -> Type {
        Type::Array(Box::new(inner), len)
    }

    /// Size in bytes of this type in the reference memory model.
    ///
    /// The *generated* VM is free to lay values out differently (indeed it is
    /// encouraged to); this size is only the canonical reference layout used
    /// by the oracle interpreter and by pointer arithmetic in the IR.
    pub fn size_bytes(&self) -> u64 {
        match self {
            Type::Void => 0,
            Type::Bool => 1,
            Type::Int(w) => w.bytes() as u64,
            Type::Float(w) => w.bytes() as u64,
            Type::Ptr(_) | Type::Func(_) => 8,
            Type::Array(inner, n) => inner.size_bytes() * n,
            Type::Struct(fields) => fields.iter().map(Type::size_bytes).sum(),
        }
    }

    #[inline]
    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            Type::Bool | Type::Int(_) | Type::Float(_) | Type::Ptr(_) | Type::Func(_)
        )
    }
}

impl fmt::Debug for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::Void => write!(f, "void"),
            Type::Bool => write!(f, "bool"),
            Type::Int(w) => write!(f, "{w:?}"),
            Type::Float(w) => write!(f, "{w:?}"),
            Type::Ptr(inner) => write!(f, "*{inner:?}"),
            Type::Array(inner, n) => write!(f, "[{inner:?}; {n}]"),
            Type::Struct(fields) => {
                write!(f, "{{")?;
                for (i, t) in fields.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{t:?}")?;
                }
                write!(f, "}}")
            }
            Type::Func(ft) => write!(f, "{ft:?}"),
        }
    }
}

/// The type of a function: parameter types and a single return type
/// (`Type::Void` when nothing is returned).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub params: Vec<Type>,
    pub ret: Type,
}

impl fmt::Debug for FuncType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fn(")?;
        for (i, t) in self.params.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{t:?}")?;
        }
        write!(f, ") -> {:?}", self.ret)
    }
}
