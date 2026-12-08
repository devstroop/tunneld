use sha2::{Digest, Sha256};

/// Hash a high-entropy token/secret with SHA-256 (dev-grade; upgrade to Argon2id for low-entropy).
pub fn hash_secret(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(secret);
    h.finalize().into()
}

pub fn verify_secret(secret: &[u8], expected_hash: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    hash_secret(secret).ct_eq(expected_hash).into()
}
