//! Scrypt(N=1024, r=1, p=1) proof-of-work hashing for Litecoin and Dogecoin parent headers.

/// Computes `Scrypt(N=1024, r=1, p=1)` of an 80-byte wire header salted with itself.
pub fn scrypt_pow_hash(raw_header: &[u8; 80]) -> [u8; 32] {
    let params = scrypt::Params::new(10, 1, 1).expect("scrypt N=1024, r=1, p=1 parameters");
    let mut out = [0u8; 32];
    scrypt::scrypt(raw_header, raw_header, &params, &mut out).expect("32-byte scrypt output");
    out
}
