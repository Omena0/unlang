//! `unlang-rtcore`: runtime primitives shared by the reference interpreter
//! (the oracle) and the generated-program VM.
//!
//! Keeping [`Value`] arithmetic, [`Memory`], the [`Host`] boundary and the
//! [`Scalar`] kind in one crate guarantees the oracle and the VM compute
//! bit-identical results, which is what makes differential verification
//! meaningful.

mod host;
mod memory;
mod value;
pub mod rng;

pub use host::{BuiltinHost, Host, HostEvent};
pub use memory::{MemError, Memory};
pub use value::{
    float_bin, float_cmp, float_to_int, int_bin, int_cmp, int_to_float, sext, Scalar, Value,
};
