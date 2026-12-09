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

/// Hex-encode bytes.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Hex-decode (lower or upper case) into fixed 32-byte hash. Returns None on bad input.
pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
