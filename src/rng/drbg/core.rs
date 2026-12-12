//! [CTR_DRBG] SP 800-90A §10.2 — generic over `DrbgBlockCipher`.
//!
//! `legacy.rs` (AES-256 하드코딩) 으로부터 Task 4 에서 trait 기반으로 이식.
//! `KcmvpDrbg = Drbg<AesKey256>` 별칭은 `mod.rs` 참조.
//!
//! 상태 버퍼는 `Box<[u8]>` (런타임 크기) — `feature(generic_const_exprs)` 회피.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::rng::drbg::df::block_cipher_df;
use crate::rng::drbg::trait_def::DrbgBlockCipher;
use crate::rng::entropy::{fetch_hw_rdrand, HealthTests};

/// 128-bit big-endian counter 증가 (mod 2^(8*BLOCKLEN)). SP 800-90A §10.2.1.
#[inline]
pub(crate) fn increment_counter(v: &mut [u8]) {
    // V is secret: always walk the full counter so the iteration count does
    // not depend on how far the carry propagates.
    let mut carry: u16 = 1;
    for b in v.iter_mut().rev() {
        let sum = *b as u16 + carry;
        *b = sum as u8;
        carry = sum >> 8;
    }
}

/// DRBG 내부 상태 (CSP). Drop 시 zeroize.
///
/// `Box<[u8]>` 두 개 — `key` (KEYLEN 바이트), `v` (BLOCKLEN 바이트).
/// `Zeroize` 는 두 슬라이스 본문을 0으로 채움.
pub(crate) struct DrbgState {
    pub(crate) key: Box<[u8]>,
    pub(crate) v: Box<[u8]>,
    pub(crate) reseed_counter: u64,
    /// 인스턴스 수명 동안 고정 — instantiate 시 결정. KCAVP `use DF` / `no DF` 헤더 반영.
    pub(crate) use_df: bool,
}

impl Zeroize for DrbgState {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
        // reseed_counter == 0 marks the state as uninstantiated, so a wiped
        // state can never be used to generate from the all-zero Key/V.
        self.reseed_counter = 0;
    }
}

impl Drop for DrbgState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DrbgState {}

/// SP 800-90A §10.2 CTR_DRBG generic 컨테이너.
///
/// `B` 는 블록 암호 백엔드 (AES-128/192/256, LEA, ARIA, SEED, HIGHT).
/// `KcmvpDrbg = Drbg<AesKey256>` 별칭이 외부 운영 진입점.
pub struct Drbg<B: DrbgBlockCipher> {
    pub(crate) state: DrbgState,
    pub(crate) previous_block: Box<[u8]>, // CRNGT 직전 블록 캐시 (BLOCKLEN)
    pub(crate) health: HealthTests,       // SP 800-90B RCT + APT (raw entropy 대상)
    _phantom: core::marker::PhantomData<B>,
}

/// Wipes Key/V and the cached output block. The instance is left
/// uninstantiated (`generate` fails until it is seeded again).
impl<B: DrbgBlockCipher> Zeroize for Drbg<B> {
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.previous_block.zeroize();
    }
}

impl<B: DrbgBlockCipher> Drop for Drbg<B> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<B: DrbgBlockCipher> ZeroizeOnDrop for Drbg<B> {}

impl<B: DrbgBlockCipher> Drbg<B> {
    pub(crate) const MAX_RESEED_LIMIT: u64 = 1_000_000;

    /// SP 800-90A Table 3 max_number_of_bits_per_request: 2^19 bits for a
    /// 128-bit block cipher, 2^13 bits for a 64-bit block cipher (HIGHT).
    pub(crate) const MAX_BYTES_PER_REQUEST: usize =
        if B::BLOCKLEN >= 16 { 1 << 16 } else { 1 << 10 };

    /// 0으로 초기화된 DRBG. PowerOn 자가시험 통과 후 첫 `reseed()`로 실 시드 주입 필요.
    pub(crate) fn new_zeroed() -> Self {
        Self {
            state: DrbgState {
                key: vec![0u8; B::KEYLEN].into_boxed_slice(),
                v: vec![0u8; B::BLOCKLEN].into_boxed_slice(),
                reseed_counter: 0,
                use_df: true,
            },
            previous_block: vec![0u8; B::BLOCKLEN].into_boxed_slice(),
            health: HealthTests::new_for_full_entropy_bytes(),
            _phantom: core::marker::PhantomData,
        }
    }

    /// SP 800-90A §9.1 Instantiate — **결정적** 진입점.
    ///
    /// NIST CAVS / KCAVP DRBG 벡터 검증용. 운영 경로에선 `reseed()`만 사용.
    /// `entropy_input || nonce || personalization` → BCDF → Update(seed). reseed_counter=1.
    ///
    /// 주의: 이 호출은 SP 800-90B 건전성 시험을 거치지 않는다 (입력이 시험자 제공).
    #[allow(dead_code)] // KCAVP DRBG 러너 추가 시 사용.
    pub(crate) fn instantiate_with_entropy(
        &mut self,
        entropy_input: &[u8],
        nonce: &[u8],
        personalization: &[u8],
        use_df: bool,
    ) -> Result<(), &'static str> {
        let seedlen = B::KEYLEN + B::BLOCKLEN;
        // Validate before touching the state: a rejected call must not leave
        // a live instance at Key = V = 0.
        if !use_df && entropy_input.len() != seedlen {
            return Err("NO_DF_ENTROPY_LEN_MISMATCH");
        }
        // SP 800-90A §8.6.3 — entropy_input ≥ security_strength (= KEYLEN bytes).
        if use_df && entropy_input.len() < B::KEYLEN {
            return Err("DRBG_ENTROPY_TOO_SHORT");
        }
        if !use_df && personalization.len() > seedlen {
            return Err("NO_DF_PERSONALIZATION_TOO_LONG");
        }
        self.state.use_df = use_df;
        // Key, V를 0으로 리셋 (CTR_DRBG_Instantiate 사양)
        self.state.key.zeroize();
        self.state.v.zeroize();

        let mut seed = vec![0u8; seedlen];

        if use_df {
            let mut seed_material: Vec<u8> =
                Vec::with_capacity(entropy_input.len() + nonce.len() + personalization.len());
            seed_material.extend_from_slice(entropy_input);
            seed_material.extend_from_slice(nonce);
            seed_material.extend_from_slice(personalization);
            block_cipher_df::<B>(&seed_material, &mut seed);
            seed_material.zeroize();
        } else {
            // §10.2.1.3.1 — entropy_input 길이는 정확히 seedlen (위에서 검증), perso는 ≤ seedlen 이며 zero-pad XOR
            seed.copy_from_slice(entropy_input);
            for i in 0..personalization.len() {
                seed[i] ^= personalization[i];
            }
            // nonce 는 no-DF 모드에서 사용하지 않음 (KCAVP `.req` 도 NonceLen=0)
            let _ = nonce;
        }

        self.ctr_drbg_update(&seed);
        self.state.reseed_counter = 1;
        seed.zeroize();
        Ok(())
    }

    /// SP 800-90A §10.2.1.4 Reseed — 명시적 entropy + additional_input 결정적 경로.
    ///
    /// KCAVP DRBG 벡터(reseed flag = true, PR mode)에서 사용. 운영용은 `reseed()`.
    /// 건전성 시험은 수행하지 않음 (시험자 제공 입력).
    #[allow(dead_code)]
    pub(crate) fn reseed_with_entropy(
        &mut self,
        entropy_input: &[u8],
        addl: &[u8],
    ) -> Result<(), &'static str> {
        let seedlen = B::KEYLEN + B::BLOCKLEN;
        let mut seed = vec![0u8; seedlen];

        if self.state.use_df {
            if entropy_input.len() < B::KEYLEN {
                return Err("DRBG_ENTROPY_TOO_SHORT");
            }
            let mut sm: Vec<u8> = Vec::with_capacity(entropy_input.len() + addl.len());
            sm.extend_from_slice(entropy_input);
            sm.extend_from_slice(addl);
            block_cipher_df::<B>(&sm, &mut seed);
            sm.zeroize();
        } else {
            if entropy_input.len() != seedlen {
                return Err("NO_DF_ENTROPY_LEN_MISMATCH");
            }
            if addl.len() > seedlen {
                return Err("NO_DF_ADDITIONAL_INPUT_TOO_LONG");
            }
            seed.copy_from_slice(entropy_input);
            for i in 0..addl.len() {
                seed[i] ^= addl[i];
            }
        }
        self.ctr_drbg_update(&seed);
        self.state.reseed_counter = 1;
        seed.zeroize();
        Ok(())
    }

    /// 엔트로피 수집 및 재시딩 (SP 800-90A §9.2, §10.2.1.4) — 운영 경로.
    ///
    /// 1. 커널 엔트로피 32바이트 (`getrandom`)
    /// 2. 하드웨어 엔트로피 32바이트 (`RDRAND`, 불가 플랫폼은 스킵)
    /// 3. SP 800-90B RCT + APT 건전성 시험
    /// 4. 논스 16바이트
    /// 5. seed_material → §10.3.2 Block_Cipher_df → seedlen 바이트
    /// 6. `ctr_drbg_update(seed)` — Key/V 갱신
    /// 7. `reseed_counter = 1`
    ///
    /// KCMVP — RDRAND 단독 의존 금지 + DF 적용 + 건전성 시험.
    pub fn reseed(&mut self) -> Result<(), &'static str> {
        let seedlen = B::KEYLEN + B::BLOCKLEN;

        // Seed buffers are `Zeroizing`, so every return path (health-test
        // failure, getrandom error, success) wipes them.

        // 1. 커널 엔트로피
        let mut kernel_entropy = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut kernel_entropy[..]).map_err(|_| "KERNEL_ENTROPY_FAILED")?;

        // 2. 하드웨어 엔트로피 (있으면 혼합)
        let hw_entropy: Option<Zeroizing<[u8; 32]>> = fetch_hw_rdrand().map(Zeroizing::new);

        // 3. SP 800-90B 건전성 시험
        for &b in kernel_entropy.iter() {
            if self.health.add_sample(b).is_err() {
                return Err("ENTROPY_HEALTH_TEST_FAILED");
            }
        }
        if let Some(hw) = hw_entropy.as_ref() {
            for &b in hw.iter() {
                if self.health.add_sample(b).is_err() {
                    return Err("ENTROPY_HEALTH_TEST_FAILED");
                }
            }
        }

        // 4. 논스
        let mut nonce = Zeroizing::new([0u8; 16]);
        getrandom::getrandom(&mut nonce[..]).map_err(|_| "NONCE_ENTROPY_FAILED")?;

        // 5. seed_material 연결 → BCDF
        let mut seed_material: Zeroizing<Vec<u8>> =
            Zeroizing::new(Vec::with_capacity(kernel_entropy.len() + 32 + nonce.len()));
        seed_material.extend_from_slice(&kernel_entropy[..]);
        if let Some(hw) = hw_entropy.as_ref() {
            seed_material.extend_from_slice(&hw[..]);
        }
        seed_material.extend_from_slice(&nonce[..]);

        let mut mixed_seed = Zeroizing::new(vec![0u8; seedlen]);
        block_cipher_df::<B>(&seed_material, &mut mixed_seed);

        // 6. 내부 상태 갱신
        self.ctr_drbg_update(&mixed_seed);
        // 7. 재시딩 카운터 초기화
        self.state.reseed_counter = 1;

        Ok(())
    }

    /// 난수 생성 + CRNGT (SP 800-90A §10.2.1.5.1).
    ///
    /// `addl` 은 추가 입력 (additional_input). 빈 슬라이스면 step 2 의 Update 생략 +
    /// step 6 에서 `0^seedlen` 으로 Update. 비어있지 않으면 BCDF → step 2 Update,
    /// step 6 에서도 같은 처리된 addl 로 Update (NIST CAVS no-reseed-with-addl 경로).
    ///
    /// 현재 운영/legacy 경로는 항상 `addl=&[]` — KCAVP no-DF 경로 도입 시 확장.
    pub fn generate(&mut self, out_buffer: &mut [u8], addl: &[u8]) -> Result<(), &'static str> {
        // reseed_counter == 0: never seeded (Key = V = 0). Refuse to produce output.
        if self.state.reseed_counter == 0 {
            return Err("DRBG_NOT_INSTANTIATED");
        }
        if self.state.reseed_counter > Self::MAX_RESEED_LIMIT {
            return Err("RESEED_REQUIRED");
        }
        if out_buffer.len() > Self::MAX_BYTES_PER_REQUEST {
            return Err("GENERATE_REQUEST_TOO_LONG");
        }

        let seedlen = B::KEYLEN + B::BLOCKLEN;
        let blocklen = B::BLOCKLEN;
        if !self.state.use_df && addl.len() > seedlen {
            return Err("NO_DF_ADDITIONAL_INPUT_TOO_LONG");
        }

        // step 2: addl 처리 — 비어있으면 zero seed로 간주 (Update 생략 동등).
        let mut processed_addl = vec![0u8; seedlen];
        if !addl.is_empty() {
            if self.state.use_df {
                block_cipher_df::<B>(addl, &mut processed_addl);
            } else {
                // no-DF: addl (≤ seedlen, 위에서 검증) 을 zero-pad 하여 seedlen 으로 정렬
                processed_addl[..addl.len()].copy_from_slice(addl);
            }
            self.ctr_drbg_update(&processed_addl);
        }

        let cipher = B::new(&self.state.key).expect("KEYLEN invariant");

        // One block buffer for the whole request (was one heap allocation per block).
        let mut new_block = vec![0u8; blocklen];
        for chunk in out_buffer.chunks_mut(blocklen) {
            increment_counter(&mut self.state.v);
            cipher.encrypt_block(&self.state.v, &mut new_block);

            // CRNGT: 직전 블록과 동일하면 하드웨어 결함으로 간주
            if new_block[..] == self.previous_block[..] {
                // Fail closed: hand back no output from this request and
                // leave the instance uninstantiated until it is reseeded.
                new_block.zeroize();
                processed_addl.zeroize();
                out_buffer.zeroize();
                self.zeroize();
                return Err("CRITICAL_RNG_FAILURE_CRNGT");
            }

            self.previous_block.copy_from_slice(&new_block);
            chunk.copy_from_slice(&new_block[..chunk.len()]);
        }
        new_block.zeroize();

        // step 6: Update(processed_addl) — addl 비어있으면 0^seedlen.
        self.ctr_drbg_update(&processed_addl);
        self.state.reseed_counter += 1;

        processed_addl.zeroize();
        Ok(())
    }

    /// SP 800-90A §10.2.1.5.2 Generate with prediction resistance.
    ///
    /// 설계 결정: PR 엔트로피는 명시적 `pr_entropy: &[u8]` 인자로 주입 — 콜백/큐 대안 대비
    /// (1) Engine `Arc<Mutex<Drbg>>` 소유권과 충돌 없음, (2) KCAVP `.req` 의 `EntropyInputPR` 가
    /// 호출당 정확히 한 번 제공되는 구조와 1:1 일치, (3) 비-PR 호출 경로에 클로저 강제 안 함.
    /// 동작: §10.2.1.5.2 step 4 — reseed_with_entropy(pr_entropy, addl) 후 generate(addl=&[]).
    #[allow(dead_code)]
    pub(crate) fn generate_with_pr(
        &mut self,
        out_buffer: &mut [u8],
        pr_entropy: &[u8],
        addl: &[u8],
    ) -> Result<(), &'static str> {
        self.reseed_with_entropy(pr_entropy, addl)?;
        // §10.2.1.5.2 step 7: post-reseed Update 의 additional_input 은 빈 슬라이스
        self.generate(out_buffer, &[])
    }

    // --- 테스트 전용 internal accessor (KCMVP 경계 외부로 비밀 노출 금지) ---

    #[cfg(test)]
    pub(crate) fn peek_key_for_test(&self) -> Vec<u8> {
        self.state.key.to_vec()
    }

    #[cfg(test)]
    pub(crate) fn peek_reseed_counter_for_test(&self) -> u64 {
        self.state.reseed_counter
    }

    /// SP 800-90A §10.2.1.2 CTR_DRBG_Update(provided_data, Key, V).
    ///
    /// `provided_data.len() == B::KEYLEN + B::BLOCKLEN` (= seedlen) invariant.
    pub(crate) fn ctr_drbg_update(&mut self, provided_data: &[u8]) {
        let keylen = B::KEYLEN;
        let blocklen = B::BLOCKLEN;
        let seedlen = keylen + blocklen;
        debug_assert_eq!(provided_data.len(), seedlen, "provided_data 길이 == seedlen");

        let cipher = B::new(&self.state.key).expect("KEYLEN invariant");
        let iters = (seedlen + blocklen - 1) / blocklen;
        let mut temp = vec![0u8; iters * blocklen];
        let mut block = vec![0u8; blocklen];
        for i in 0..iters {
            increment_counter(&mut self.state.v);
            cipher.encrypt_block(&self.state.v, &mut block);
            temp[i * blocklen..(i + 1) * blocklen].copy_from_slice(&block);
        }
        // temp[..seedlen] XOR provided_data
        for i in 0..seedlen {
            temp[i] ^= provided_data[i];
        }
        self.state.key.copy_from_slice(&temp[..keylen]);
        self.state.v.copy_from_slice(&temp[keylen..seedlen]);
        temp.zeroize();
        block.zeroize();
    }
}
