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

#[test]
fn rejected_instantiate_leaves_state_untouched() {
    let mut d = seeded();
    let key = d.peek_key_for_test();
    let v = d.state.v.to_vec();
    // AES-256 no-DF needs exactly 48 bytes of entropy; 32 is rejected.
    assert_eq!(
        d.instantiate_with_entropy(&[0u8; 32], &[], b"", false),
        Err("NO_DF_ENTROPY_LEN_MISMATCH")
    );
    assert_eq!(d.peek_key_for_test(), key, "rejected call must not wipe Key");
    assert_eq!(d.state.v.to_vec(), v);
    assert!(d.state.use_df, "rejected call must not flip the DF mode");
    assert_eq!(d.peek_reseed_counter_for_test(), 1);
}

#[test]
fn drbg_wipes_cached_output_block() {
    use zeroize::Zeroize;
    fn assert_zeroize_on_drop<X: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<T>();

    let mut d = seeded();
    let mut out = [0u8; 32];
    d.generate(&mut out, &[]).unwrap();
    // The CRNGT cache holds the last output block (half of a 32-byte key).
    assert_eq!(&d.previous_block[..], &out[16..]);

    d.zeroize(); // same routine Drop runs
    assert!(d.previous_block.iter().all(|&b| b == 0));
    assert!(d.peek_key_for_test().iter().all(|&b| b == 0));
    assert_eq!(d.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
}
