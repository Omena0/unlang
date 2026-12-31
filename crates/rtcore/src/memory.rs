//! Flat little-endian byte memory with a bump allocator.
//!
//! This is the *reference* memory model. The generated VM is explicitly
//! allowed (and encouraged) to represent memory differently; only the
//! externally observable behaviour must match, and raw VM memory layout is not
//! externally observable. Offset 0 is reserved as null.

use crate::value::{Scalar, Value};
use unlang_ir::{FloatWidth, IntWidth, Type};

#[derive(Debug, Clone, PartialEq)]
pub enum MemError {
    OutOfBounds { addr: u64, len: u64 },
    NullDeref,
}

pub struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    pub fn new() -> Self {
        // Reserve the first 8 bytes so that address 0 is null and small
        // null-relative accesses fault rather than alias real data.
        Memory { bytes: vec![0; 8] }
    }

    /// Bump-allocate `size` bytes (8-byte aligned), returning the base address.
    pub fn alloc(&mut self, size: u64) -> u64 {
        let base = ((self.bytes.len() as u64) + 7) & !7;
        let end = base + size.max(1);
        self.bytes.resize(end as usize, 0);
        base
    }

    fn slice(&self, addr: u64, len: u64) -> Result<&[u8], MemError> {
        if addr == 0 {
            return Err(MemError::NullDeref);
        }
        let end = addr.checked_add(len).ok_or(MemError::OutOfBounds { addr, len })?;
        self.bytes
            .get(addr as usize..end as usize)
            .ok_or(MemError::OutOfBounds { addr, len })
    }

    fn slice_mut(&mut self, addr: u64, len: u64) -> Result<&mut [u8], MemError> {
        if addr == 0 {
            return Err(MemError::NullDeref);
        }
        let end = addr.checked_add(len).ok_or(MemError::OutOfBounds { addr, len })?;
        self.bytes
            .get_mut(addr as usize..end as usize)
            .ok_or(MemError::OutOfBounds { addr, len })
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemError> {
        let dst = self.slice_mut(addr, data.len() as u64)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, addr: u64, len: u64) -> Result<Vec<u8>, MemError> {
        Ok(self.slice(addr, len)?.to_vec())
    }

    /// Load a scalar value of `ty` from `addr`.
    pub fn load(&self, addr: u64, ty: &Type) -> Result<Value, MemError> {
        match ty {
            Type::Bool => Ok(Value::Bool(self.slice(addr, 1)?[0] != 0)),
            Type::Int(w) => {
                let bytes = self.slice(addr, w.bytes() as u64)?;
                Ok(Value::Int(le_to_u64(bytes), *w))
            }
            Type::Float(w) => {
                let bytes = self.slice(addr, w.bytes() as u64)?;
                Ok(Value::Float(le_to_u64(bytes), *w))
            }
            Type::Ptr(_) | Type::Func(_) => {
                let bytes = self.slice(addr, 8)?;
                Ok(Value::Ptr(le_to_u64(bytes)))
            }
            Type::Void | Type::Array(..) | Type::Struct(..) => {
                // Aggregates are loaded field-by-field by the interpreter; a
                // whole-aggregate load is not a scalar operation.
                Err(MemError::OutOfBounds { addr, len: 0 })
            }
        }
    }

    /// Store a scalar `value` of `ty` to `addr`.
    pub fn store(&mut self, addr: u64, value: Value, ty: &Type) -> Result<(), MemError> {
        let (bits, len) = match ty {
            Type::Bool => (value.as_bool() as u64, 1u64),
            Type::Int(w) => (value.bits(), w.bytes() as u64),
            Type::Float(w) => (value.bits(), w.bytes() as u64),
            Type::Ptr(_) | Type::Func(_) => (value.as_ptr(), 8),
            Type::Void | Type::Array(..) | Type::Struct(..) => {
                return Err(MemError::OutOfBounds { addr, len: 0 })
            }
        };
        let buf = bits.to_le_bytes();
        self.write_bytes(addr, &buf[..len as usize])
    }

    /// Load a scalar by [`Scalar`] kind (the VM's accessor).
    pub fn load_scalar(&self, addr: u64, s: Scalar) -> Result<Value, MemError> {
        let bytes = self.slice(addr, s.byte_len())?;
        Ok(match s {
            Scalar::Bool => Value::Bool(bytes[0] != 0),
            Scalar::Int(w) => Value::Int(le_to_u64(bytes), w),
            Scalar::Float(w) => Value::Float(le_to_u64(bytes), w),
            Scalar::Ptr => Value::Ptr(le_to_u64(bytes)),
        })
    }

    /// Store raw `bits` as a scalar of kind `s` (the VM's accessor).
    pub fn store_scalar(&mut self, addr: u64, bits: u64, s: Scalar) -> Result<(), MemError> {
        let len = s.byte_len() as usize;
        let buf = bits.to_le_bytes();
        self.write_bytes(addr, &buf[..len])
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

fn le_to_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(buf)
}

/// Default scalar size for `load`/`store` dispatch and alignment helpers.
/// Used by the VM generator when choosing memory representations.
#[allow(dead_code)]
pub fn scalar_width_bytes(ty: &Type) -> Option<u64> {
    match ty {
        Type::Bool => Some(1),
        Type::Int(IntWidth::I8) => Some(1),
        Type::Int(IntWidth::I16) => Some(2),
        Type::Int(IntWidth::I32) => Some(4),
        Type::Int(IntWidth::I64) => Some(8),
        Type::Float(FloatWidth::F32) => Some(4),
        Type::Float(FloatWidth::F64) => Some(8),
        Type::Ptr(_) | Type::Func(_) => Some(8),
        _ => None,
    }
}
