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

#[test]
fn crngt_failure_wipes_output_and_takes_drbg_out_of_service() {
    let mut a = seeded();
    let mut first = [0u8; 16];
    a.generate(&mut first, &[]).unwrap();

    // Same seed, CRNGT cache primed with the block it is about to produce.
    let mut b = seeded();
    b.previous_block.copy_from_slice(&first);
    let mut out = [0xAAu8; 32];
    assert_eq!(b.generate(&mut out, &[]), Err("CRITICAL_RNG_FAILURE_CRNGT"));
    assert_eq!(out, [0u8; 32], "a failed request must not leave data in the buffer");
    assert!(b.peek_key_for_test().iter().all(|&x| x == 0));
    assert_eq!(b.generate(&mut out, &[]), Err("DRBG_NOT_INSTANTIATED"));
}

#[test]
fn generate_enforces_max_bytes_per_request() {
    use crate::core::hight::HightKey128;

    // 128-bit block: 2^19 bits = 65536 bytes (SP 800-90A Table 3).
    let mut d = seeded();
    let mut buf = vec![0u8; 65537];
    assert_eq!(d.generate(&mut buf, &[]), Err("GENERATE_REQUEST_TOO_LONG"));
    assert_eq!(d.peek_reseed_counter_for_test(), 1, "rejected request must not advance state");
    d.generate(&mut buf[..65536], &[]).unwrap();

    // 64-bit block: 2^13 bits = 1024 bytes.
    let mut h: Drbg<HightKey128> = Drbg::new_zeroed();
    h.instantiate_with_entropy(&[0x11; 24], &[0x22; 8], b"", true).unwrap();
    let mut buf = vec![0u8; 1025];
    assert_eq!(h.generate(&mut buf, &[]), Err("GENERATE_REQUEST_TOO_LONG"));
    h.generate(&mut buf[..1024], &[]).unwrap();
}

#[test]
fn no_df_rejects_inputs_longer_than_seedlen() {
    // AES-256 seedlen = 48. Without a DF, longer inputs cannot be absorbed
    // and must be rejected rather than silently truncated.
    let mut d = T::new_zeroed();
    assert_eq!(
        d.instantiate_with_entropy(&[0xAB; 48], &[], &[0x01; 49], false),
        Err("NO_DF_PERSONALIZATION_TOO_LONG")
    );
    assert_eq!(d.peek_reseed_counter_for_test(), 0);

    d.instantiate_with_entropy(&[0xAB; 48], &[], &[0x01; 48], false).unwrap();
    let key = d.peek_key_for_test();
    let mut out = [0u8; 16];
    assert_eq!(d.generate(&mut out, &[0x02; 49]), Err("NO_DF_ADDITIONAL_INPUT_TOO_LONG"));
    assert_eq!(
        d.reseed_with_entropy(&[0xCD; 48], &[0x03; 49]),
        Err("NO_DF_ADDITIONAL_INPUT_TOO_LONG")
    );
    assert_eq!(d.peek_key_for_test(), key, "rejected calls must not change state");
    d.generate(&mut out, &[0x02; 48]).unwrap();
    d.reseed_with_entropy(&[0xCD; 48], &[0x03; 48]).unwrap();
}

#[test]
fn df_mode_rejects_entropy_below_security_strength() {
    // SP 800-90A 8.6.3: entropy_input must carry at least security_strength
    // bits (KEYLEN bytes). AES-256: 32 bytes.
    let mut d = T::new_zeroed();
    assert_eq!(
        d.instantiate_with_entropy(&[], &[0x22; 16], b"perso", true),
        Err("DRBG_ENTROPY_TOO_SHORT")
    );
    assert_eq!(
        d.instantiate_with_entropy(&[0x11; 31], &[0x22; 16], b"", true),
        Err("DRBG_ENTROPY_TOO_SHORT")
    );
    assert_eq!(d.peek_reseed_counter_for_test(), 0);

    let mut d = seeded();
    let key = d.peek_key_for_test();
    assert_eq!(d.reseed_with_entropy(&[], b"addl"), Err("DRBG_ENTROPY_TOO_SHORT"));
    assert_eq!(d.reseed_with_entropy(&[0x33; 31], &[]), Err("DRBG_ENTROPY_TOO_SHORT"));
    let mut out = [0u8; 16];
    assert_eq!(d.generate_with_pr(&mut out, &[0x33; 31], &[]), Err("DRBG_ENTROPY_TOO_SHORT"));
    assert_eq!(d.peek_key_for_test(), key);
    d.reseed_with_entropy(&[0x33; 32], &[]).unwrap();
}

#[test]
fn increment_counter_matches_integer_add_for_all_carry_lengths() {
    use crate::rng::drbg::core::increment_counter;
    // 16-byte V against u128, with the carry stopping at every byte position.
    for ff_bytes in 0..=16usize {
        let mut v = [0x5Au8; 16];
        for b in v.iter_mut().rev().take(ff_bytes) {
            *b = 0xFF;
        }
        let expect = u128::from_be_bytes(v).wrapping_add(1).to_be_bytes();
        increment_counter(&mut v);
        assert_eq!(v, expect, "{ff_bytes} trailing 0xFF bytes");
    }
    // 8-byte V (HIGHT) against u64.
    for ff_bytes in 0..=8usize {
        let mut v = [0xA5u8; 8];
        for b in v.iter_mut().rev().take(ff_bytes) {
            *b = 0xFF;
        }
        let expect = u64::from_be_bytes(v).wrapping_add(1).to_be_bytes();
        increment_counter(&mut v);
        assert_eq!(v, expect);
    }
}
