//! CTR_DRBG — SP 800-90A §10.2, generic over block cipher.
//!
//! See `src/rng/drbg/` for the implementation. Cipher types come from
//! `kor-block-ciphers` via the shim in `src/core.rs`.

pub mod core;
pub mod rng;

pub use crate::rng::drbg::{BlockCipherKind, Drbg, DrbgBlockCipher, KcmvpDrbg};
pub use crate::rng::entropy;
