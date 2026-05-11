//! SP 800-90B 엔트로피 수집 + §4.4 건전성 시험.
//!
//! 이 모듈은 KcmvpDrbg의 `reseed()` 경로에 필요한 원시연산을 제공.
//!
//! 1. `fetch_hw_rdrand()`  — x86_64 RDRAND 기반 하드웨어 엔트로피.
//!                           다른 아키텍처 또는 기능 미지원 시 `None` 반환.
//! 2. `HealthTests`        — SP 800-90B §4.4 RCT (Repetition Count Test) + APT (Adaptive Proportion Test).
//!                           원시 엔트로피 스트림의 고장·정체 감지.
//!
//! Task 3 이전: 본 모듈에 SP 800-90A §10.3.2 `block_cipher_df` (AES-256 하드코딩)도 있었으나,
//! 이제 `crate::rng::drbg::df::block_cipher_df<B: DrbgBlockCipher>` 로 일반화되어 이전됨.

/// 하드웨어 난수(RDRAND)로 32바이트 수집. 불가 시 `None`.
///
/// - x86_64: `RDRAND` CPUID 검사 → 64비트씩 4회, 각 호출 최대 10회 재시도(Intel 권장)
/// - 그 외 아키텍처: 항상 `None` (getrandom이 유일한 엔트로피원)
///
/// **중요**: KCMVP는 RDRAND 단독 의존을 금지하므로, 이 함수의 반환값은 반드시
/// 커널 엔트로피와 혼합해서 사용해야 함.
pub fn fetch_hw_rdrand() -> Option<[u8; 32]> {
    #[cfg(target_arch = "x86_64")]
    {
        if !std::is_x86_feature_detected!("rdrand") {
            return None;
        }
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            let mut v: u64 = 0;
            let mut ok = false;
            for _ in 0..10 {
                // SAFETY: is_x86_feature_detected!가 RDRAND 지원을 확인했음
                if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1 {
                    ok = true;
                    break;
                }
            }
            if !ok {
                return None;
            }
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        Some(out)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

// ============================================================================
// SP 800-90B §4.4 건전성 시험 (Health Tests)
// ============================================================================

/// 건전성 시험 실패 원인
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum HealthTestError {
    /// RCT (§4.4.1) — 같은 값이 cutoff 이상 연속 관측
    RctFailure,
    /// APT (§4.4.2) — 윈도우 내 특정 값 빈도가 cutoff 초과
    AptFailure,
}

/// SP 800-90B §4.4 연속 건전성 시험.
///
/// 스트리밍 방식 — `add_sample(byte)`를 엔트로피 바이트마다 호출하고 실패 시 즉시 reseed 중단.
/// 상태는 엔트로피원 수명 동안 지속 (재시작 시에만 리셋).
///
/// ## 파라미터 (바이트 단위, 완전 엔트로피 가정)
///
/// - **H** (min-entropy) = 8 bits/byte (커널 엔트로피·RDRAND 가정)
/// - **α** (false alarm) = 2^-30
/// - **RCT cutoff** C = 1 + ⌈-log₂(α) / H⌉ = 1 + ⌈30/8⌉ = **5**
///   → 같은 바이트가 연속 5회 관측되면 실패
/// - **APT window** W = 512, cutoff ≈ **13**
///   → Binomial(512, 2^-8)의 상위 α-분위. 실 엔트로피에서 평균 카운트 2, 13σ 이상 이탈 감지
///
/// 두 파라미터 모두 실 kernel getrandom 스트림에서 사실상 false-positive 불가능 (<2^-30)
/// 하면서 stuck-bit / 고정값 반복 같은 RNG 고장은 즉시 감지.
pub struct HealthTests {
    // --- RCT ---
    rct_cutoff: u32,
    rct_last: Option<u8>,
    rct_count: u32,

    // --- APT ---
    apt_window_size: u32,
    apt_cutoff: u32,
    apt_pos: u32,
    apt_ref: u8,
    apt_count: u32,
}

impl HealthTests {
    /// 완전 엔트로피 바이트(H=8 bits/byte, α=2^-30) 기준 파라미터.
    pub fn new_for_full_entropy_bytes() -> Self {
        Self::with_params(5, 512, 13)
    }

    /// 수동 파라미터 구성 (테스트·튜닝용).
    ///
    /// - `rct_cutoff`: 이 횟수 이상 같은 값 연속 관측 시 실패. ≥2 권장.
    /// - `apt_window_size`: APT 윈도우 W. 보통 512 (멀티비트) 또는 1024 (1비트).
    /// - `apt_cutoff`: 윈도우 내 기준값 출현 허용 최대 횟수. 초과 시 실패.
    pub fn with_params(rct_cutoff: u32, apt_window_size: u32, apt_cutoff: u32) -> Self {
        assert!(rct_cutoff >= 2, "RCT cutoff >= 2");
        assert!(apt_window_size >= 1, "APT window size >= 1");
        Self {
            rct_cutoff,
            rct_last: None,
            rct_count: 0,
            apt_window_size,
            apt_cutoff,
            apt_pos: 0,
            apt_ref: 0,
            apt_count: 0,
        }
    }

    /// 엔트로피 바이트 1개를 시험에 통과시킴. 둘 중 하나라도 실패 시 Err 반환.
    pub fn add_sample(&mut self, sample: u8) -> Result<(), HealthTestError> {
        // --- RCT (§4.4.1) ---
        match self.rct_last {
            Some(prev) if prev == sample => {
                self.rct_count += 1;
                if self.rct_count >= self.rct_cutoff {
                    return Err(HealthTestError::RctFailure);
                }
            }
            _ => {
                self.rct_last = Some(sample);
                self.rct_count = 1;
            }
        }

        // --- APT (§4.4.2) ---
        if self.apt_pos == 0 {
            // 새 윈도우 시작: 기준값과 카운트 초기화
            self.apt_ref = sample;
            self.apt_count = 1;
        } else if sample == self.apt_ref {
            self.apt_count += 1;
            if self.apt_count > self.apt_cutoff {
                return Err(HealthTestError::AptFailure);
            }
        }
        self.apt_pos += 1;
        if self.apt_pos >= self.apt_window_size {
            self.apt_pos = 0; // 다음 윈도우
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- fetch_hw_rdrand ---

    #[test]
    fn fetch_hw_rdrand_returns_32_bytes_or_none() {
        // 플랫폼 의존: x86_64 + RDRAND 있으면 Some, 그 외는 None
        match fetch_hw_rdrand() {
            Some(bytes) => {
                // 32바이트 전부 0일 확률: 1/2^256. 사실상 불가능 → 0이면 RDRAND 결함 의심
                assert!(
                    bytes.iter().any(|&b| b != 0),
                    "RDRAND 전부 0 반환: 하드웨어 결함 가능"
                );
            }
            None => {
                // aarch64/wasm/i686 등에서 정상 경로
            }
        }
    }

    // bcdf_* 테스트들은 Task 3에서 `crate::rng::drbg::df` 모듈로 이전됨
    // (`df_aes256_matches_legacy_output` 가 회귀 앵커로 동작).

    // --- HealthTests ---

    #[test]
    fn health_tests_pass_on_random_kernel_entropy() {
        // 기본 파라미터로 32바이트의 실 kernel entropy를 반복적으로 통과시키면
        // false-positive가 뜨지 않아야 함 (α=2^-30 이므로 확률적 통과)
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        for _ in 0..10 {
            let mut buf = [0u8; 32];
            getrandom::getrandom(&mut buf).unwrap();
            for &b in &buf {
                ht.add_sample(b).expect("실 엔트로피는 통과해야 함");
            }
        }
    }

    #[test]
    fn rct_detects_stuck_value_at_cutoff() {
        // cutoff=5 → 5번째 같은 값에서 실패
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        for _ in 0..4 {
            ht.add_sample(0x42).expect("1~4회 연속은 통과");
        }
        assert_eq!(
            ht.add_sample(0x42),
            Err(HealthTestError::RctFailure),
            "5번째 동일 값에서 RCT 실패"
        );
    }

    #[test]
    fn rct_resets_on_different_sample() {
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        // 4회 연속 0x42 → 다른 값 → 다시 4회 연속 0x42 (카운트 리셋 확인)
        for _ in 0..4 {
            ht.add_sample(0x42).unwrap();
        }
        ht.add_sample(0x00).unwrap(); // 리셋
        for _ in 0..4 {
            ht.add_sample(0x42).expect("리셋 이후 4회는 다시 통과");
        }
    }

    #[test]
    fn apt_detects_dominant_value_in_window() {
        // 작은 윈도우로 명확한 APT 실패 구성: W=10, cutoff=3
        let mut ht = HealthTests::with_params(100, 10, 3);
        // 기준값 = 첫 샘플
        ht.add_sample(0xAA).unwrap(); // pos 0: ref=0xAA, count=1
        // 다른 샘플 3개
        ht.add_sample(0x01).unwrap();
        ht.add_sample(0x02).unwrap();
        ht.add_sample(0x03).unwrap();
        // ref 값 재등장 (count=2)
        ht.add_sample(0xAA).unwrap();
        // ref 값 재등장 (count=3)
        ht.add_sample(0xAA).unwrap();
        // ref 값 재등장 (count=4 > cutoff 3) → 실패
        assert_eq!(
            ht.add_sample(0xAA),
            Err(HealthTestError::AptFailure),
            "윈도우 내 cutoff 초과 출현 시 APT 실패"
        );
    }

    #[test]
    fn apt_resets_at_window_boundary() {
        // W=4, cutoff=2. 첫 윈도우는 간신히 통과 가능 구성으로 시작
        // RCT cutoff는 크게(100) 둬서 RCT 경로 비관여
        let mut ht = HealthTests::with_params(100, 4, 2);
        // 윈도우 1: pos 0..3
        ht.add_sample(0xAA).unwrap(); // ref=0xAA, count=1
        ht.add_sample(0x01).unwrap();
        ht.add_sample(0xAA).unwrap(); // count=2 (cutoff=2, 초과 안 함)
        ht.add_sample(0x02).unwrap(); // pos 3 → 다음 pos=4 → wrap
        // 윈도우 2: 완전 새 카운트 (0xAA 2개가 있어도 첫 값이 ref)
        ht.add_sample(0xBB).unwrap(); // ref=0xBB, count=1
        ht.add_sample(0xAA).unwrap(); // ref와 다름, 무시
        ht.add_sample(0xAA).unwrap();
        ht.add_sample(0xAA).unwrap();
        // 여기까지 APT는 실패하지 않아야 — 윈도우 경계에서 상태 리셋 확인
    }

    #[test]
    fn apt_does_not_fire_on_random_input() {
        // 큰 윈도우(512) cutoff(13)로 실 엔트로피 통과 확인 (이중검증)
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        let mut buf = [0u8; 4096]; // 여러 윈도우 분량
        getrandom::getrandom(&mut buf).unwrap();
        for &b in &buf {
            ht.add_sample(b).expect("실 엔트로피로 APT false-positive 없어야");
        }
    }

    #[test]
    fn health_tests_detect_constant_stream() {
        // [0x00; 100] 전체 고정값 → RCT가 5번째에서 즉시 잡아야
        let mut ht = HealthTests::new_for_full_entropy_bytes();
        let mut failed_at = None;
        for i in 0..100 {
            if ht.add_sample(0x00).is_err() {
                failed_at = Some(i);
                break;
            }
        }
        assert_eq!(failed_at, Some(4), "0,1,2,3까지 카운트, 인덱스 4(5번째)에서 실패");
    }
}
