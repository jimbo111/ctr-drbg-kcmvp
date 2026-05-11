//! Shim — re-exports cipher types from `kor-block-ciphers` under the same
//! `crate::core::<cipher>::*` paths the DRBG backend code expects.
//! No source edits to `src/rng/**` required.

pub mod aes {
    pub use kor_block_ciphers::{AesKey128, AesKey192, AesKey256};
}

pub mod lea {
    pub use kor_block_ciphers::{LeaKey128, LeaKey192, LeaKey256};
}

pub mod aria {
    pub use kor_block_ciphers::{AriaKey128, AriaKey192, AriaKey256};
}

pub mod seed {
    pub use kor_block_ciphers::SeedKey128;
}

pub mod hight {
    pub use kor_block_ciphers::HightKey128;
}
