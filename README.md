# ctr-drbg-kcmvp

A pure-Rust CTR_DRBG implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Features

- **CTR_DRBG** — SP 800-90A §10.2, generic over its block cipher backend
- **Five backend families** — AES (128/192/256), LEA (128/192/256), ARIA (128/192/256), SEED-128, HIGHT-128
- **Four operating modes** — derivation function on/off × prediction resistance on/off
- **Health tests** — SP 800-90B entropy assessment plus RCT (Repetition Count Test) and APT (Adaptive Proportion Test)
- **CRNGT** — continuous random-number generator test; the first block is discarded, every subsequent block is compared against the previous one
- **Auto key wipe** — internal state (V, Key) uses `ZeroizeOnDrop` so it disappears when scope ends
- **Convenience alias** — `KcmvpDrbg = Drbg<AesKey256>` for the default production setup
- **53 tests** — golden KAT vectors, reseed / generate sequences, counter-increment invariants, and seedlen checks

## KCAVP validation

This module clears the CTR_DRBG portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 44 DRBGVS categories (5 backends × 4 operating modes).

> **The certificate image will be added at `docs/kcavp-certificate.png`.**
> Drop the file at that path and it will render in the section below.

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Dependencies

Block cipher backends come from [`kor-block-ciphers`](https://github.com/jimbo111/kor-block-ciphers) as a git dependency — `cargo build` fetches it automatically, no extra setup.

## Usage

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

## Build and test

```bash
cargo build --release
cargo test           # 53/53 passing
```

## License

MIT.
