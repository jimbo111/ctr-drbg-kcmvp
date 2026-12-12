//! Regression tests for the 2026-12 security review.

use crate::core::aes::AesKey256;
use crate::rng::drbg::core::Drbg;

type T = Drbg<AesKey256>;

fn seeded() -> T {
    let mut d = T::new_zeroed();
    d.instantiate_with_entropy(&[0x5A; 32], &[0xA5; 16], b"", true).unwrap();
    d
}

#[test]
fn generate_rejects_uninstantiated_state() {
    let mut d = T::new_zeroed();
    let mut out = [0u8; 16];
    assert_eq!(d.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
    assert_eq!(out, [0u8; 16]);
    // Seeding makes it usable.
    let mut d = seeded();
    d.generate(&mut out, &[]).unwrap();
}
