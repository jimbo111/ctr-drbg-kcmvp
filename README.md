# ctr-drbg-kcmvp

순수 Rust로 작성한 CTR_DRBG 구현체. 한국 KCMVP의 알고리즘 시험 도구인 KCAVP 채점을 통과했습니다.

A pure-Rust CTR_DRBG implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

---

## 한국어

### 특징

- **CTR_DRBG** — SP 800-90A §10.2 구현. 블록 암호 백엔드에 대해 generic
- **5종 백엔드 가족** — AES (128/192/256), LEA (128/192/256), ARIA (128/192/256), SEED-128, HIGHT-128
- **4가지 운영 모드** — derivation function 사용 여부, prediction resistance 사용 여부 조합
- **건전성 검사** — SP 800-90B 기반 엔트로피원 평가 + RCT (Repetition Count Test) + APT (Adaptive Proportion Test)
- **CRNGT** — 연속 동일 블록 검출. 첫 블록은 폐기, 이후 직전 출력과 매번 비교
- **키 자동 소각** — 내부 상태(V, Key) 모두 `ZeroizeOnDrop`. 스코프 종료 시 즉시 폐기
- **편의 별칭** — `KcmvpDrbg = Drbg<AesKey256>` (운영 기본값)
- **테스트 53개** — KAT 골든 벡터 + reseed / generate 시퀀스 + 카운터 증가 invariant + seedlen 검증

### KCAVP 인증

국가보안기술연구소(NSR)가 배포하는 KCAVP 시험 도구로 CTR_DRBG 항목 채점을 통과했습니다 — DRBGVS 44개 카테고리 (5 백엔드 × 4 운영 모드).

> **인증서 사진은 `docs/kcavp-certificate.png` 경로에 추가할 예정입니다.**
> 해당 경로에 이미지 파일을 두면 아래 섹션에 자동으로 표시됩니다.

<!-- ![KCAVP 인증서](docs/kcavp-certificate.png) -->

### 의존 관계

블록 암호 백엔드는 [`kor-block-ciphers`](https://github.com/jimbo111/kor-block-ciphers) 를 git dependency 로 가져옵니다. 별도 설정 불필요 — `cargo build` 시 자동 fetch.

### 사용 예

```toml
# Cargo.toml
[dependencies]
ctr-drbg-kcmvp = { git = "https://github.com/jimbo111/ctr-drbg-kcmvp" }
```

```rust
use ctr_drbg_kcmvp::{Drbg, KcmvpDrbg};
use kor_block_ciphers::LeaKey128;

// 기본 — AES-256 백엔드
let mut rng = KcmvpDrbg::new_zeroed();
// (실제 사용 전 instantiate(entropy, nonce, personalization) 호출 필요)

// 다른 백엔드로 교체 — LEA-128 등
let mut rng: Drbg<LeaKey128> = Drbg::new_zeroed();
```

### 빌드 및 테스트

```bash
cargo build --release
cargo test           # 53/53 통과
```

### 라이선스

MIT 라이선스.

---

## English

### Features

- **CTR_DRBG** — SP 800-90A §10.2, generic over its block cipher backend
- **Five backend families** — AES (128/192/256), LEA (128/192/256), ARIA (128/192/256), SEED-128, HIGHT-128
- **Four operating modes** — derivation function on/off × prediction resistance on/off
- **Health tests** — SP 800-90B entropy assessment plus RCT (Repetition Count Test) and APT (Adaptive Proportion Test)
- **CRNGT** — continuous random-number generator test; the first block is discarded, every subsequent block is compared against the previous one
- **Auto key wipe** — internal state (V, Key) uses `ZeroizeOnDrop` so it disappears when scope ends
- **Convenience alias** — `KcmvpDrbg = Drbg<AesKey256>` for the default production setup
- **53 tests** — golden KAT vectors, reseed / generate sequences, counter-increment invariants, and seedlen checks

### KCAVP validation

This module clears the CTR_DRBG portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 44 DRBGVS categories (5 backends × 4 operating modes).

> **The certificate image will be added at `docs/kcavp-certificate.png`.**
> Drop the file at that path and it will render in the section below.

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

### Dependencies

Block cipher backends come from [`kor-block-ciphers`](https://github.com/jimbo111/kor-block-ciphers) as a git dependency — `cargo build` fetches it automatically, no extra setup.

### Usage

```toml
# Cargo.toml
[dependencies]
ctr-drbg-kcmvp = { git = "https://github.com/jimbo111/ctr-drbg-kcmvp" }
```

```rust
use ctr_drbg_kcmvp::{Drbg, KcmvpDrbg};
use kor_block_ciphers::LeaKey128;

// Default — AES-256 backend
let mut rng = KcmvpDrbg::new_zeroed();
// (call instantiate(entropy, nonce, personalization) before real use)

// Swap to a different backend, e.g. LEA-128
let mut rng: Drbg<LeaKey128> = Drbg::new_zeroed();
```

### Build and test

```bash
cargo build --release
cargo test           # 53/53 passing
```

### License

MIT.
