//! Task 4 — `legacy.rs` 로부터 이식한 회귀 테스트.
//!
//! `Drbg<AesKey256>` 가 legacy AES-256 전용 구현과 바이트 단위로 동등함을 검증.
//! 골든 벡터는 legacy 의 `golden_vector_zero_inputs` / `golden_vector_structured_inputs`
//! 와 동일 hex (= 회귀 앵커).

use crate::core::aes::AesKey256;
use crate::rng::drbg::core::{increment_counter, Drbg};

type T = Drbg<AesKey256>;

// 헬퍼: bytes → lowercase hex
fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

// generate() refuses an uninstantiated state, so tests that only exercise
// generate() seed the instance first.
fn seeded() -> T {
    let mut d = T::new_zeroed();
    d.instantiate_with_entropy(&[0x5A; 32], &[0xA5; 16], b"", true).unwrap();
    d
}

// --- Phase 1: 실 generate / 내부 갱신 ---

#[test]
fn generate_handles_sub_block_buffer() {
    let mut drbg = seeded();
    // CRNGT가 첫 호출에서 통과하도록 previous_block 프라이밍
    drbg.previous_block.copy_from_slice(&[0xff; 16]);
    let mut buf = [0u8; 12];
    drbg.generate(&mut buf, &[]).expect("12바이트 sub-block 버퍼 성공");
}

#[test]
fn generate_handles_exact_block_buffer() {
    let mut drbg = seeded();
    drbg.previous_block.copy_from_slice(&[0xff; 16]);
    let mut buf = [0u8; 16];
    drbg.generate(&mut buf, &[]).expect("16바이트 정확 블록 버퍼 성공");
}

#[test]
fn drbg_generate_produces_distinct_blocks() {
    let mut drbg = seeded();
    let mut buf = [0u8; 32];
    drbg.generate(&mut buf, &[]).expect("실 AES generate 성공");
    let block1 = &buf[..16];
    let block2 = &buf[16..];
    assert_ne!(block1, block2, "두 블록은 V 카운터 증가로 달라야");
}

#[test]
fn drbg_generate_updates_internal_state() {
    let mut drbg = seeded();
    let key_before: Vec<u8> = drbg.state.key.to_vec();
    let v_before: Vec<u8> = drbg.state.v.to_vec();
    let counter_before = drbg.state.reseed_counter;

    let mut buf = [0u8; 16];
    drbg.generate(&mut buf, &[]).expect("generate 성공");

    assert_ne!(drbg.state.key.as_ref(), key_before.as_slice(), "key는 step 6 Update로 갱신");
    assert_ne!(drbg.state.v.as_ref(), v_before.as_slice(), "V도 갱신");
    assert_eq!(drbg.state.reseed_counter, counter_before + 1);
}

// --- Phase 2: reseed() ---

#[test]
fn reseed_changes_key_and_v_and_resets_counter() {
    let mut drbg = T::new_zeroed();
    let key_before: Vec<u8> = drbg.state.key.to_vec();
    let v_before: Vec<u8> = drbg.state.v.to_vec();
    assert_eq!(drbg.state.reseed_counter, 0);

    drbg.reseed().expect("reseed 성공 (이 플랫폼)");

    assert_ne!(drbg.state.key.as_ref(), key_before.as_slice(), "key는 reseed로 갱신");
    assert_ne!(drbg.state.v.as_ref(), v_before.as_slice(), "V도 reseed로 갱신");
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn reseed_twice_yields_different_states() {
    let mut drbg = T::new_zeroed();
    drbg.reseed().unwrap();
    let key1: Vec<u8> = drbg.state.key.to_vec();
    let v1: Vec<u8> = drbg.state.v.to_vec();

    drbg.reseed().unwrap();
    assert_ne!(drbg.state.key.as_ref(), key1.as_slice(), "2차 reseed는 다른 key");
    assert_ne!(drbg.state.v.as_ref(), v1.as_slice(), "2차 reseed는 다른 V");
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn reseed_after_generate_resets_counter() {
    let mut drbg = seeded();
    drbg.generate(&mut [0u8; 16], &[]).unwrap();
    assert!(drbg.state.reseed_counter >= 1);
    drbg.reseed().unwrap();
    assert_eq!(drbg.state.reseed_counter, 1);
}

#[test]
fn drbg_consecutive_generates_produce_different_output() {
    let mut drbg = seeded();
    let mut buf1 = [0u8; 16];
    drbg.generate(&mut buf1, &[]).expect("first generate");
    let mut buf2 = [0u8; 16];
    drbg.generate(&mut buf2, &[]).expect("second generate");
    assert_ne!(buf1, buf2, "내부 상태 갱신으로 출력 달라야");
}

// --- Phase 3: instantiate_with_entropy 결정적 진입점 ---

#[test]
fn instantiate_is_deterministic_given_inputs() {
    let entropy = [0x11u8; 32];
    let nonce = [0x22u8; 16];
    let perso = b"KCMVP CAVS test vector";

    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    b.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    assert_eq!(a.state.key, b.state.key);
    assert_eq!(a.state.v, b.state.v);
    assert_eq!(a.state.reseed_counter, 1);

    let mut out_a = [0u8; 64];
    let mut out_b = [0u8; 64];
    a.generate(&mut out_a, &[]).unwrap();
    b.generate(&mut out_b, &[]).unwrap();
    assert_eq!(out_a, out_b, "결정적 instantiate → 결정적 generate");
}

#[test]
fn instantiate_differs_on_different_entropy() {
    let nonce = [0x22u8; 16];
    let perso = b"";
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&[0x11; 32], &nonce, perso, true).unwrap();
    b.instantiate_with_entropy(&[0x99; 32], &nonce, perso, true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 엔트로피 → 다른 key");
}

#[test]
fn instantiate_differs_on_different_nonce() {
    let entropy = [0x11u8; 32];
    let perso = b"";
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &[0x22; 16], perso, true).unwrap();
    b.instantiate_with_entropy(&entropy, &[0xAA; 16], perso, true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 nonce → 다른 key");
}

#[test]
fn instantiate_differs_on_different_personalization() {
    let entropy = [0x11u8; 32];
    let nonce = [0x22u8; 16];
    let mut a = T::new_zeroed();
    let mut b = T::new_zeroed();
    a.instantiate_with_entropy(&entropy, &nonce, b"perso A", true).unwrap();
    b.instantiate_with_entropy(&entropy, &nonce, b"perso B", true).unwrap();
    assert_ne!(a.state.key, b.state.key, "다른 perso → 다른 key");
}

#[test]
fn instantiate_then_generate_known_length() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0x55; 32], &[0x66; 16], b"", true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).expect("generate after instantiate");
    assert!(out.iter().any(|&b| b != 0));
    assert_ne!(&out[..16], &out[16..32], "V 카운터 증가로 두 블록 달라야");
}

// --- Phase 3: 골든 벡터 회귀 시험 (legacy.rs 와 hex 동일) ---

#[test]
fn golden_vector_zero_inputs() {
    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&[0u8; 32], &[0u8; 16], b"", true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).unwrap();
    const GOLDEN: &str = concat!(
        "dfb7562471bc8733263067393a7f762d1183091668c39b8db5c676cde70abaf2",
        "e11199b7cd2f378c15be83835588d34ee72589dd297a40885bec6cb5c7b9288a",
    );
    assert_eq!(to_hex(&out), GOLDEN, "zero-inputs golden vector");
}

#[test]
fn golden_vector_structured_inputs() {
    let entropy: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    ];
    let nonce: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    ];
    let perso = b"crypto-module KCMVP 2026-04-23";

    let mut drbg = T::new_zeroed();
    drbg.instantiate_with_entropy(&entropy, &nonce, perso, true).unwrap();
    let mut out = [0u8; 64];
    drbg.generate(&mut out, &[]).unwrap();
    const GOLDEN: &str = concat!(
        "3e051b731fde61fb136a240214e3df042c59ad6abd989714e667ccab41cbecd9",
        "e11c410eb34ce85bf0b417a688423987f8c17a60d0c3ddc439cac25bfc2a1f00",
    );
    assert_eq!(to_hex(&out), GOLDEN, "structured-inputs golden vector");
}

// --- Phase 3: counter overflow ---

#[test]
fn increment_counter_wraps_on_full_overflow() {
    let mut v = [0xFFu8; 16];
    increment_counter(&mut v);
    assert_eq!(v, [0u8; 16], "전 비트 1 → 다음은 0 (mod 2^128)");
}

// --- Task 7: PR (prediction resistance) mode ---

#[test]
fn pr_changes_state_and_output_per_call() {
    // 두 PR generate 호출은 각각 새 pr_entropy 로 reseed → 다른 출력 + 다른 key
    // reseed_counter 트레이스: instantiate=1 → PR call#1 (reseed→1, gen+1=2) →
    //                          PR call#2 (reseed→1, gen+1=2) ⇒ 최종 2
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x10; 32], &[0x20; 16], b"", true).unwrap();

    let mut out1 = [0u8; 32];
    d.generate_with_pr(&mut out1, &[0xA0; 32], &[]).unwrap();
    let key_after_1 = d.peek_key_for_test();

    let mut out2 = [0u8; 32];
    d.generate_with_pr(&mut out2, &[0xB0; 32], &[]).unwrap();
    let key_after_2 = d.peek_key_for_test();

    assert_ne!(out1, out2);
    assert_ne!(key_after_1, key_after_2, "PR call마다 reseed → key 갱신");
    assert_eq!(d.peek_reseed_counter_for_test(), 2);
}

#[test]
fn pr_no_df_aes128_seedlen_validated() {
    // no-DF 모드 PR 호출: pr_entropy 길이 != seedlen 이면 reseed_with_entropy 가 거부
    use crate::core::aes::AesKey128;
    let mut d: Drbg<AesKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xEE; 32], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    let r = d.generate_with_pr(&mut out, &[0u8; 24] /* wrong len */, &[]);
    assert!(r.is_err());
}

// --- Task 6: no-DF mode entropy length validation ---

#[test]
fn no_df_rejects_wrong_entropy_length() {
    // AES-256 no-DF 는 entropy_input 길이가 정확히 seedlen(=48)이어야 함.
    // 32바이트 입력은 거부.
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    let r = d.instantiate_with_entropy(&[0u8; 32], &[], b"", false /* no DF */);
    assert_eq!(r, Err("NO_DF_ENTROPY_LEN_MISMATCH"), "AES-256 no-DF는 entropy=48바이트 정확");
}

#[test]
fn no_df_aes256_accepts_seedlen_entropy() {
    // 정확한 seedlen(48) 입력 → 성공, generate 출력 비-영(non-zero)
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xAB; 48], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).unwrap();
    assert!(out.iter().any(|&b| b != 0));
}

#[test]
fn no_df_aes128_seedlen_32() {
    // AES-128 의 seedlen = 16+16 = 32. no-DF + 32바이트 entropy 정상 동작
    use crate::core::aes::AesKey128;
    let mut d: Drbg<AesKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0xCD; 32], &[], b"", false).unwrap();
    let mut out = [0u8; 16];
    d.generate(&mut out, &[]).unwrap();
    assert!(out.iter().any(|&b| b != 0));
}

// --- Task 5: additional_input round-trip ---

#[test]
fn addl_input_changes_output() {
    // 동일 instantiate 입력 + 다른 addl → 다른 출력 (additional_input 이 generate 단계에 반영)
    let mut a: Drbg<AesKey256> = Drbg::new_zeroed();
    a.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut out_a = [0u8; 32];
    a.generate(&mut out_a, &[]).unwrap();

    let mut b: Drbg<AesKey256> = Drbg::new_zeroed();
    b.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut out_b = [0u8; 32];
    b.generate(&mut out_b, b"some addl").unwrap();
    assert_ne!(out_a, out_b, "additional_input은 출력에 영향");
}

#[test]
fn reseed_with_entropy_addl_round_trip() {
    // reseed_with_entropy: key 갱신 + reseed_counter=1 리셋
    let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x33; 32], &[0x44; 16], b"", true).unwrap();
    let key_before = d.peek_key_for_test();
    d.reseed_with_entropy(&[0x55; 32], b"addl").unwrap();
    assert_ne!(d.peek_key_for_test(), key_before);
    assert_eq!(d.peek_reseed_counter_for_test(), 1);
}

// --- Task 8: LEA backend round-trip ---

#[test]
fn lea128_drbg_round_trip() {
    use crate::core::lea::LeaKey128;
    // LEA-128 seedlen = 16+16 = 32. use_df=true 이면 entropy 길이 임의지만 명료성 위해 32.
    let mut d: Drbg<LeaKey128> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 32], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 32], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b, "reseed 후 출력은 달라야");
}

#[test]
fn lea192_drbg_round_trip() {
    use crate::core::lea::LeaKey192;
    // LEA-192 seedlen = 24+16 = 40.
    let mut d: Drbg<LeaKey192> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 40], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 40], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b);
}

#[test]
fn lea256_drbg_round_trip() {
    use crate::core::lea::LeaKey256;
    // LEA-256 seedlen = 32+16 = 48.
    let mut d: Drbg<LeaKey256> = Drbg::new_zeroed();
    d.instantiate_with_entropy(&[0x11; 48], &[0x22; 16], b"", true).unwrap();
    let mut a = [0u8; 32];
    d.generate(&mut a, &[]).unwrap();
    d.reseed_with_entropy(&[0x33; 48], &[]).unwrap();
    let mut b = [0u8; 32];
    d.generate(&mut b, &[]).unwrap();
    assert_ne!(a, b);
}

// --- Task 14: 독립 Python 레퍼런스 (scripts/drbg_reference.py) 와의 5-튜플 교차검증 ---

#[test]
fn cross_check_python_reference_5_triples() {
    // Python 레퍼런스(SP 800-90A AES-256 CTR_DRBG, use_df=true, no PR)와
    // 동일 시퀀스(instantiate → generate(addl0) → reseed → generate(addl1)) 결과가
    // 바이트 단위로 일치해야 함. 기대 hex 는 scripts/drbg_reference.py 출력.
    struct Triple {
        entropy: &'static [u8],
        nonce: &'static [u8],
        perso: &'static [u8],
        addl0: &'static [u8],
        reseed_entropy: &'static [u8],
        reseed_addl: &'static [u8],
        addl1: &'static [u8],
        out_bits: usize,
        expected_hex: &'static str,
    }

    let triples: [Triple; 5] = [
        Triple {
            entropy: &[0x00; 32], nonce: &[0x00; 16], perso: b"",
            addl0: b"", reseed_entropy: &[0x00; 32], reseed_addl: b"", addl1: b"",
            out_bits: 512,
            expected_hex: "a0115ad13efd9adbde05ffd56e5f602f6df8540566448e5e5045d96ebd2a193ffff85c4704b84c6d1aa96ff78b7484ba79a2735367b0a5950b669344bc5acea4",
        },
        Triple {
            entropy: &[0x11; 32], nonce: &[0x22; 16], perso: b"",
            addl0: b"", reseed_entropy: &[0x33; 32], reseed_addl: b"", addl1: b"",
            out_bits: 256,
            expected_hex: "40b3fa254a2c7c8c0cfa5abf2a9120ee03395f82b57b6852944d190fcab7148f",
        },
        Triple {
            entropy: &[0xAA; 32], nonce: &[0xBB; 16], perso: b"persona1",
            addl0: b"addl-one", reseed_entropy: &[0xCC; 32], reseed_addl: b"rsd-addl", addl1: b"addl-two",
            out_bits: 512,
            expected_hex: "2564bc05e78113db7049905cb2e02bbe07d4a6391fd9d854c6808b08dc4fe62d123ec7458e45995e4126b3f75c1432e308e51e08c1281a8ace69e2d229577b75",
        },
        Triple {
            entropy: &[
                0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
                16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            ],
            nonce: &[16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31],
            perso: b"",
            addl0: b"",
            reseed_entropy: &[
                32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,
                48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,
            ],
            reseed_addl: b"",
            addl1: b"",
            out_bits: 256,
            expected_hex: "b9923c2392db82743ab68930dfd70c056df72a69dc6a9a01f844792f87b45484",
        },
        Triple {
            entropy: &[0xFF; 32], nonce: &[0xEE; 16], perso: &[0x01; 16],
            addl0: &[0x02; 8], reseed_entropy: &[0xDD; 32], reseed_addl: &[0x03; 4], addl1: &[0x04; 16],
            out_bits: 384,
            expected_hex: "9550b5f53077df894b2b0ce95cd9ef553de223d1be506a8d3449ecea4948b0e37f360546d18f0504264d827e043a26df",
        },
    ];

    for (i, t) in triples.iter().enumerate() {
        let mut d: Drbg<AesKey256> = Drbg::new_zeroed();
        d.instantiate_with_entropy(t.entropy, t.nonce, t.perso, true).unwrap();
        let mut buf = vec![0u8; t.out_bits / 8];
        d.generate(&mut buf, t.addl0).unwrap();
        d.reseed_with_entropy(t.reseed_entropy, t.reseed_addl).unwrap();
        d.generate(&mut buf, t.addl1).unwrap();
        assert_eq!(to_hex(&buf), t.expected_hex, "triple {} mismatch", i);
    }
}

#[test]
fn increment_counter_carries_through_low_bytes() {
    let mut v = [0u8; 16];
    v[15] = 0xFF;
    v[14] = 0x01;
    increment_counter(&mut v);
    assert_eq!(v[15], 0x00);
    assert_eq!(v[14], 0x02, "하위 바이트 오버플로 → 다음 바이트 +1");
}
