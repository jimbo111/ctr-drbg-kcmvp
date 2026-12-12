//! SP 800-90A §10.3.2 Block_Cipher_df — generic over `DrbgBlockCipher`.
//!
//! 가변 길이 입력 → seedlen(=KEYLEN+BLOCKLEN) 바이트로 축약.
//! 내부적으로 §10.3.3 BCC(Block Cipher Chaining, CBC-MAC with IV=0)를 사용.

use super::trait_def::DrbgBlockCipher;
use zeroize::Zeroize;

/// 일반화된 SP 800-90A §10.3.2 Block_Cipher_df.
///
/// 알고리즘 (seedlen = B::KEYLEN + B::BLOCKLEN):
/// ```text
/// L = len(input) (BE u32)
/// N = seedlen   (BE u32)
/// S = L || N || input || 0x80 || 0x00*  (BLOCKLEN 배수 패딩)
///
/// K_df = 0x00 0x01 ... (KEYLEN 바이트, 고정)
/// temp = []
/// for i = 0..ceil(seedlen / BLOCKLEN):
///     IV = BE32(i) || 0x00 * (BLOCKLEN-4)
///     temp ||= BCC(K_df, IV || S)
/// K' = temp[0..KEYLEN]
/// X  = temp[KEYLEN..KEYLEN+BLOCKLEN]
/// out = []
/// for j = 0..ceil(seedlen / BLOCKLEN):
///     X = B_encrypt(K', X)
///     out ||= X
/// ```
///
/// `out` 길이는 정확히 `B::KEYLEN + B::BLOCKLEN` (= seedlen)이어야 함.
pub fn block_cipher_df<B: DrbgBlockCipher>(input: &[u8], out: &mut [u8]) {
    let keylen = B::KEYLEN;
    let blocklen = B::BLOCKLEN;
    let seedlen = keylen + blocklen;
    assert_eq!(out.len(), seedlen, "out 길이는 seedlen(=KEYLEN+BLOCKLEN)이어야 함");

    // 1. S = BE32(L) || BE32(N) || input || 0x80 || zero-pad (blocklen 배수)
    let l = input.len() as u32;
    let n = seedlen as u32;
    let mut s: Vec<u8> = Vec::with_capacity(8 + input.len() + blocklen);
    s.extend_from_slice(&l.to_be_bytes());
    s.extend_from_slice(&n.to_be_bytes());
    s.extend_from_slice(input);
    s.push(0x80);
    while s.len() % blocklen != 0 {
        s.push(0x00);
    }

    // 2. 고정 파생 키 K_df = 0x00 0x01 ... (KEYLEN 바이트, SP 800-90A §10.3.2 규정)
    let mut k_df = vec![0u8; keylen];
    for i in 0..keylen {
        k_df[i] = i as u8;
    }
    let cipher_df = B::new(&k_df).expect("K_df 길이는 KEYLEN과 일치");

    // 3. 첫 루프: BCC(IV=[i, 0..]) 반복으로 seedlen 바이트 수집
    let iterations = (seedlen + blocklen - 1) / blocklen;
    let mut temp = vec![0u8; iterations * blocklen];
    let mut cv = vec![0u8; blocklen];
    let mut xored = vec![0u8; blocklen];
    let mut next_cv = vec![0u8; blocklen];
    for i in 0..iterations {
        // IV = BE32(i) || 0..
        let mut iv = vec![0u8; blocklen];
        iv[..4].copy_from_slice(&(i as u32).to_be_bytes());

        // BCC: chaining=0, 첫 입력=IV → cv = E(K_df, 0 XOR IV) = E(K_df, IV)
        cipher_df.encrypt_block(&iv, &mut cv);
        // 이후 S를 blocklen 단위로 이어 처리
        for chunk in s.chunks(blocklen) {
            for j in 0..blocklen {
                xored[j] = cv[j] ^ chunk[j];
            }
            cipher_df.encrypt_block(&xored, &mut next_cv);
            cv.copy_from_slice(&next_cv);
        }

        let start = i * blocklen;
        temp[start..start + blocklen].copy_from_slice(&cv);

        iv.zeroize();
    }

    // 4. K' = temp[0..keylen], X = temp[keylen..keylen+blocklen]
    let mut k_prime = vec![0u8; keylen];
    k_prime.copy_from_slice(&temp[..keylen]);
    let mut x = vec![0u8; blocklen];
    x.copy_from_slice(&temp[keylen..keylen + blocklen]);
    let cipher_out = B::new(&k_prime).expect("K' 길이는 KEYLEN과 일치");

    // 5. 두 번째 루프: X = E(K', X) 반복하여 seedlen 바이트 출력
    let out_iters = (seedlen + blocklen - 1) / blocklen;
    let mut next_x = vec![0u8; blocklen];
    let mut written = 0;
    for _ in 0..out_iters {
        cipher_out.encrypt_block(&x, &mut next_x);
        x.copy_from_slice(&next_x);
        let take = core::cmp::min(blocklen, seedlen - written);
        out[written..written + take].copy_from_slice(&x[..take]);
        written += take;
    }

    // 6. CSP 위생 — 중간 버퍼 zeroize
    s.zeroize();
    temp.zeroize();
    cv.zeroize();
    xored.zeroize();
    next_cv.zeroize();
    next_x.zeroize();
    k_df.zeroize();
    k_prime.zeroize();
    x.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::aes::AesKey256;

    /// Task 3 회귀 앵커 — Task 0/2 시점의 legacy `entropy::block_cipher_df`
    /// (AES-256 하드코딩 버전) 가 `b"some entropy material"` 에 대해 만든 출력.
    /// 신규 generic 구현은 이와 바이트 단위로 일치해야 함.
    const LEGACY_AES256_HEX: &str =
        "972488d137218f6a16c921fcf706ad55a231d914eb7c55e76466c6aebf678902156bac809c6c1f9ba2dc56bf0d9d8963";

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn df_aes256_matches_legacy_output() {
        let mut out = [0u8; 48];
        block_cipher_df::<AesKey256>(b"some entropy material", &mut out);
        assert_eq!(hex_encode(&out), LEGACY_AES256_HEX,
            "generic df<AesKey256> 가 legacy entropy::block_cipher_df 와 일치해야 함");
    }

    /// A wrong-size output buffer must be rejected in release builds too
    /// (previously a `debug_assert`: a long buffer kept an unwritten tail).
    #[test]
    #[should_panic(expected = "seedlen")]
    fn df_rejects_wrong_output_length() {
        let mut out = [0u8; 49];
        block_cipher_df::<AesKey256>(b"some entropy material", &mut out);
    }

    // TODO Task 8: LEA-128 backend 구현 후 df_lea128_smoke 추가.
    // TODO HIGHT(BLOCKLEN=8) seedlen=24 케이스 검증 — Task 11 등에서 추가.
}
