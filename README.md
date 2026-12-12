# ctr-drbg-kcmvp

A pure-Rust CTR_DRBG implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Features

- **CTR_DRBG** — SP 800-90A §10.2, generic over its block cipher backend
- **Five backend families** — AES (128/192/256), LEA (128/192/256), ARIA (128/192/256), SEED-128, HIGHT-128
- **Operating modes** — the implementation covers derivation function on/off × prediction resistance on/off. Only the derivation-function, no-prediction-resistance configuration is reachable through the public API (`reseed()` + `generate()`); the deterministic entry points for the other three are crate-private
- **Seeding** — `reseed()` draws 32 bytes and a 16-byte nonce from the OS RNG (`getrandom`), mixes in 32 bytes of RDRAND output on x86_64 when available, and passes them through `Block_Cipher_df`
- **Health tests** — the SP 800-90B §4.4 continuous tests, RCT (Repetition Count Test) and APT (Adaptive Proportion Test), run on the bytes collected by `reseed()`, with cutoffs that assume full-entropy bytes. No SP 800-90B entropy estimation is performed, and the OS RNG output is already conditioned, not a raw noise source
- **CRNGT** — every output block is compared with the previous one (the first block is compared with an all-zero block). On a match the request returns an error, the output buffer is wiped and the instance must be reseeded
- **Limits** — at most 65536 bytes per `generate()` call (1024 bytes with the 64-bit-block HIGHT backend), and `generate()` returns `RESEED_REQUIRED` after 1,000,000 calls since the last reseed
- **Auto state wipe** — Key, V and the cached output block are zeroized when the DRBG is dropped
- **Type alias** — `KcmvpDrbg = Drbg<AesKey256>`
- **62 tests** — regression vectors, reseed / generate sequences, counter-increment checks, input-length checks and failure-path checks

## KCAVP validation

This module clears the CTR_DRBG portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 44 DRBGVS categories (5 backends × 4 operating modes).

> **The certificate image will be added at `docs/kcavp-certificate.png`.**

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Dependencies

Block cipher backends come from [`kor-block-ciphers`](https://github.com/jimbo111/kor-block-ciphers) as a git dependency — `cargo build` fetches it automatically, no extra setup. The dependency is not pinned to a commit, so a build uses whatever is on that repository's default branch at the time.

## Usage

```toml
# Cargo.toml
[dependencies]
ctr-drbg-kcmvp = { git = "https://github.com/jimbo111/ctr-drbg-kcmvp" }
```

For reproducible builds, pin the dependency to a commit with `rev = "<commit hash>"`.

**Current limitation: there is no public constructor.** `Drbg::new_zeroed()` and the deterministic `instantiate_with_entropy()` are `pub(crate)`, so code outside this crate cannot create a `Drbg` or `KcmvpDrbg` yet. The public methods on an existing instance are:

```rust
// Seed or reseed from the OS RNG (always uses the derivation function).
pub fn reseed(&mut self) -> Result<(), &'static str>;

// Fill `out` with random bytes. `addl` is optional additional input (may be empty).
// Fails with "DRBG_NOT_INSTANTIATED" until `reseed()` has succeeded once.
pub fn generate(&mut self, out: &mut [u8], addl: &[u8]) -> Result<(), &'static str>;
```

Backend types are re-exported under `ctr_drbg_kcmvp::core` (for example `ctr_drbg_kcmvp::core::lea::LeaKey128` for `Drbg<LeaKey128>`).

## Build and test

```bash
cargo build --release
cargo test           # 62 tests
```

## Security status

- **Not independently audited.** No third-party security review has been done. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
- **Not usable as a library yet** because of the missing public constructor described above.
- **Test vectors.** The byte-exact vectors in the test suite are regression vectors for the AES-256 backend. The LEA, ARIA, SEED and HIGHT backends are covered by block-level and round-trip checks only. The official KCAVP / NIST CAVS DRBG vectors and a vector runner are not included in this repository (`src/rng/drbg/tests/kcavp_kat.rs` is an empty placeholder).
- **Failure handling.** A CRNGT failure takes the instance out of service until it is reseeded. A health-test failure in `reseed()` returns an error but is not sticky: the previous Key/V stay usable.
- **DF-mode input checks.** Entropy input shorter than the security strength is rejected. A minimum nonce length and the SP 800-90A maximum input lengths are not enforced.
- **HIGHT backend.** A 64-bit block gives a much smaller security margin than the 128-bit-block backends; prefer those.
- **Side channels.** The block cipher backends inherit the limitations listed in the [`kor-block-ciphers` README](https://github.com/jimbo111/kor-block-ciphers#security-status).
- Error values are `&'static str`; source comments are mostly in Korean.

## License

MIT.
