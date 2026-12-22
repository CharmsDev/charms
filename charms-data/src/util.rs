//! CBOR serialization for Charms values.

use anyhow::{Result, ensure};
use ciborium_io::Read;
use core::fmt::Debug;
use serde::{Serialize, de::DeserializeOwned};

/// Deserialize a CBOR value from a reader (e.g. `&[u8]` or `std::io::stdin()`).
pub fn read<T, R>(s: R) -> Result<T>
where
    T: DeserializeOwned,
    R: Read,
    R::Error: Debug + Send + Sync + 'static,
{
    Ok(ciborium::from_reader(s)?)
}

/// Deserialize a single CBOR value from `bytes`, rejecting any trailing bytes after the value.
pub fn read_exact<T>(mut bytes: &[u8]) -> Result<T>
where
    T: DeserializeOwned,
{
    let value = ciborium::from_reader(&mut bytes)?;
    ensure!(
        bytes.is_empty(),
        "trailing bytes after CBOR value ({} bytes remaining)",
        bytes.len()
    );
    Ok(value)
}

/// Serialize a value to a byte vector as CBOR.
pub fn write<T>(t: &T) -> Result<Vec<u8>>
where
    T: Serialize,
{
    let mut buf = vec![];
    ciborium::into_writer(t, &mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_exact_accepts_exact_cbor_and_rejects_trailing_bytes() {
        let mut encoded = write(&42u64).unwrap();
        assert_eq!(read_exact::<u64>(&encoded).unwrap(), 42);

        encoded.push(0x00);
        let err = read_exact::<u64>(&encoded).unwrap_err();
        assert!(
            err.to_string().contains("trailing bytes"),
            "unexpected error: {err}"
        );
    }
}
