<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="ctr-drbg-kcmvp: SP 800-90A CTR_DRBG over five block ciphers" src=".github/assets/banner-light.svg" width="100%">
</picture>

A pure-Rust CTR_DRBG (NIST SP 800-90A §10.2), generic over the AES, LEA, ARIA, SEED and HIGHT
block ciphers from [kor-block-ciphers](https://github.com/jimbo111/kor-block-ciphers). It seeds
itself from the OS RNG through the block cipher derivation function, runs the SP 800-90B
continuous health tests on the seed bytes, and compares every output block with the previous one.
It is meant for developers working toward Korea's KCMVP scheme.

> [!WARNING]
> **Not independently audited.** No third-party security review has been done.
>
> **Not usable as a library yet.** There is no public constructor: `Drbg::new_zeroed()` and the
> deterministic `instantiate_with_entropy()` are `pub(crate)`, so code outside this crate cannot
> create a `Drbg` or `KcmvpDrbg`.
>
> **KCAVP.** Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme. This module
> clears the CTR_DRBG portion of the KCAVP test suite distributed by Korea's National Security
> Research Institute (NSR) — 44 DRBGVS categories (5 backends × 4 operating modes). The certificate
> image will be added at `docs/kcavp-certificate.png`. KCAVP tests the algorithm implementation; it
> is not a KCMVP module certificate. The KCAVP vectors and the runner used for that test are not in
> this repository.

## Algorithms

| Component | Standard | Reachable from the public API |
|---|---|---|
| CTR_DRBG, derivation function on, prediction resistance off | SP 800-90A §10.2.1 | Yes: `reseed()`, `generate()` |
| CTR_DRBG, derivation function off | SP 800-90A §10.2.1 | No (crate-private deterministic entry points) |
| CTR_DRBG with prediction resistance | SP 800-90A §9.3.1, §10.2.1.5.2 | No (crate-private) |
| `Block_Cipher_df` and BCC | SP 800-90A §10.3.2, §10.3.3 | `rng::drbg::df::block_cipher_df` |
| Repetition Count Test and Adaptive Proportion Test | SP 800-90B §4.4 | `entropy::HealthTests`; also run inside `reseed()` |
| Continuous output test (CRNGT) | Each output block compared with the previous one | Inside `generate()` |

Backends (types re-exported under `ctr_drbg_kcmvp::core`):

| Backend | Type | Key bits | Block bits | seedlen (bytes) | Max bytes per `generate()` |
|---|---|---|---|---|---|
| AES-128 / 192 / 256 | `core::aes::AesKey128` / `AesKey192` / `AesKey256` | 128 / 192 / 256 | 128 | 32 / 40 / 48 | 65536 |
| LEA-128 / 192 / 256 | `core::lea::LeaKey128` / `LeaKey192` / `LeaKey256` | 128 / 192 / 256 | 128 | 32 / 40 / 48 | 65536 |
| ARIA-128 / 192 / 256 | `core::aria::AriaKey128` / `AriaKey192` / `AriaKey256` | 128 / 192 / 256 | 128 | 32 / 40 / 48 | 65536 |
| SEED-128 | `core::seed::SeedKey128` | 128 | 128 | 32 | 65536 |
| HIGHT-128 | `core::hight::HightKey128` | 128 | 64 | 24 | 1024 |

`KcmvpDrbg` is an alias for `Drbg<AesKey256>`. `generate()` returns `RESEED_REQUIRED` after
1,000,000 calls since the last reseed.

## Install

The crate is not on crates.io. Add it as a git dependency pinned to a commit:

```toml
[dependencies]
ctr-drbg-kcmvp = { git = "https://github.com/jimbo111/ctr-drbg-kcmvp", rev = "<commit>" }
```

No `rust-version` is declared; the crate uses edition 2021, so Rust 1.56 is the lowest version the
edition allows. It was built and tested with Rust 1.97.1.

This crate depends on `kor-block-ciphers` as a git dependency without a pinned commit, so a fresh
build uses that repository's default branch at the time. Commit your `Cargo.lock` to keep the
resolved commit fixed.

## Usage

The public methods on an instance are `reseed()` and `generate(out, addl)`. Until a public
constructor exists, the function below compiles but cannot be given an instance from outside the
crate.

```rust
use ctr_drbg_kcmvp::{Drbg, DrbgBlockCipher};

/// Fills `out` from `drbg`, seeding it from the OS RNG when needed.
/// Works for `KcmvpDrbg` (AES-256) and every other backend.
pub fn fill<B: DrbgBlockCipher>(drbg: &mut Drbg<B>, out: &mut [u8]) -> Result<(), &'static str> {
    match drbg.generate(out, &[]) {
        // Never seeded, past the reseed interval, or wiped after a CRNGT failure.
        Err("DRBG_NOT_INSTANTIATED") | Err("RESEED_REQUIRED") => {
            drbg.reseed()?;
            drbg.generate(out, &[])
        }
        other => other,
    }
}
```

`reseed()` takes no input: it draws its own entropy and nonce. The second argument of `generate()`
is optional additional input and may be empty. Requests longer than the per-call limit in the
table above fail with `GENERATE_REQUEST_TOO_LONG`.

## Security

| Property | Status |
|---|---|
| Constant time | The counter increment always walks the full V block, so its timing does not depend on carry length. The ciphers come from kor-block-ciphers: AES key expansion (on every AES path), the AES software fallback, ARIA and SEED use S-box tables indexed by secret bytes; LEA and HIGHT do not. The DRBG expands its secret Key again on every `generate()` and update, so the default AES-256 backend runs table-based key expansion on secret data. The CRNGT check compares blocks with ordinary slice equality. No timing measurements have been made. |
| Zeroization | Key, V and the cached previous output block are wiped on drop and after a CRNGT failure. Seed material in `reseed()`, derivation-function buffers, update buffers and processed additional input are wiped after use. Key schedule types in kor-block-ciphers wipe themselves on drop. Not wiped: the last sample byte and APT reference byte held by `HealthTests`, compiler-made copies (moves, spills), and the caller's output and additional-input buffers. |
| Randomness | `reseed()` draws 32 bytes of entropy and a 16-byte nonce from the OS RNG (`getrandom`), mixes in 32 bytes of RDRAND output on x86_64 when available, and passes them through `Block_Cipher_df`. The RCT/APT cutoffs assume full-entropy bytes. No SP 800-90B entropy estimation is performed, and the OS RNG output is already conditioned, not a raw noise source. No personalization string can be supplied through the public API. |
| Authentication | n/a: a random bit generator, no encryption or MAC. |
| Unsafe code | No `#![forbid(unsafe_code)]`. One `unsafe` block in `src/rng/entropy.rs` calls the `_rdrand64_step` intrinsic on x86_64 after runtime feature detection. |
| no_std | No. The crate uses `std` (heap buffers, `is_x86_feature_detected!`) and `getrandom`. |
| Audit | Not independently audited. |

Known limitations:

- **Failure handling.** A CRNGT failure wipes the output buffer and takes the instance out of
  service until it is reseeded. A health-test failure in `reseed()` returns an error but is not
  sticky: the previous Key and V stay usable.
- **Input checks.** With the derivation function, entropy input shorter than the security strength
  is rejected. A minimum nonce length and the SP 800-90A maximum input lengths are not enforced.
- **HIGHT backend.** A 64-bit block gives a much smaller security margin than the 128-bit-block
  backends; prefer those.
- **Side channels.** The block cipher backends inherit the limitations listed in the
  [kor-block-ciphers README](https://github.com/jimbo111/kor-block-ciphers).
- Error values are `&'static str`. Source comments are mostly in Korean.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo test
```

The suite has 62 tests (all passed on Rust 1.97.1 when this README was written). The byte-exact
vectors in the repository are:

- two AES-256 CTR_DRBG regression vectors (all-zero and structured instantiate inputs);
- five AES-256 instantiate, generate, reseed, generate sequences whose expected output came from an
  independent Python SP 800-90A reference (the script itself is not in the repository);
- one AES-256 `Block_Cipher_df` regression output;
- single-block known answers for the HIGHT (KCAVP) and SEED (RFC 4269) backends.

The LEA, ARIA, SEED and HIGHT DRBG paths are covered by block-level and round-trip checks only.
Other tests cover reseed and generate sequences, counter increment, input-length checks, the
per-request limit and failure paths. The official KCAVP and NIST CAVS DRBG vectors are not included;
`src/rng/drbg/tests/kcavp_kat.rs` is an empty placeholder.

## Related crates

| Crate | What it is | Builds on |
|---|---|---|
| [sha2-kcmvp](https://github.com/jimbo111/sha2-kcmvp) | SHA-224, SHA-256, SHA-384 and SHA-512 | Standalone |
| [hight-kcmvp](https://github.com/jimbo111/hight-kcmvp) | HIGHT-128 lightweight block cipher | Standalone |
| [aes-kcmvp](https://github.com/jimbo111/aes-kcmvp) | AES with the SP 800-38A modes and GCM | Standalone |
| [kor-block-ciphers](https://github.com/jimbo111/kor-block-ciphers) | AES, ARIA, LEA, SEED and HIGHT block ciphers | Standalone |
| **ctr-drbg-kcmvp** (this repository) | SP 800-90A CTR_DRBG over five block ciphers | kor-block-ciphers |
| [crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp) | Cryptographic module targeting KCMVP | Standalone (uses RustCrypto ml-kem, p224, crypto-bigint) |
| [pqc-he-rust](https://github.com/jimbo111/pqc-he-rust) | SLH-DSA signatures and BFV homomorphic encryption | Standalone |

## License

`MIT`. See [LICENSE](LICENSE).
