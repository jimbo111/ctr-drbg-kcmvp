mod golden;
mod kcavp_kat;
mod review;

use super::trait_def::*;

#[test]
fn block_cipher_kind_seedlens_match_spec() {
    assert_eq!(BlockCipherKind::Aes128.seedlen(), 32);
    assert_eq!(BlockCipherKind::Aes192.seedlen(), 40);
    assert_eq!(BlockCipherKind::Aes256.seedlen(), 48);
    assert_eq!(BlockCipherKind::Lea128.seedlen(), 32);
    assert_eq!(BlockCipherKind::Lea256.seedlen(), 48);
    assert_eq!(BlockCipherKind::Hight128.seedlen(), 24); // 16 + 8
}
