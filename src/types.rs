//! Protocol byte types for this suite.
pub use super::profile::key_names::*;
use super::profile::{
  ecdsa::{self, Signature, VerifyingKey},
  FIELD_BYTES,
};
pub use crate::wire::*;

/// An affine NIST public key in canonical big-endian coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey {
  /// The affine x-coordinate.
  pub x: [u8; FIELD_BYTES],
  /// The affine y-coordinate.
  pub y: [u8; FIELD_BYTES],
}

impl PublicKey {
  /// Decodes the uncompressed SEC 1 point into the suite's verifying key.
  pub fn verifying_key(&self) -> Result<VerifyingKey, AuthDictError> {
    let mut sec1 = [0u8; 1 + 2 * FIELD_BYTES];
    sec1[0] = 4;
    sec1[1..1 + FIELD_BYTES].copy_from_slice(&self.x);
    sec1[1 + FIELD_BYTES..].copy_from_slice(&self.y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| AuthDictError::InvalidEncoding)
  }
}

impl From<&VerifyingKey> for PublicKey {
  fn from(key: &VerifyingKey) -> Self {
    let encoded = key.to_encoded_point(false);
    Self {
      x: (*encoded
        .x()
        .expect("an uncompressed point has an x-coordinate"))
      .into(),
      y: (*encoded
        .y()
        .expect("an uncompressed point has a y-coordinate"))
      .into(),
    }
  }
}

/// Big-endian scalar 1: the witness value for scalars and coordinates a circuit leaves ungated.
pub const SCALAR_ONE: [u8; FIELD_BYTES] = {
  let mut encoded = [0u8; FIELD_BYTES];
  encoded[FIELD_BYTES - 1] = 1;
  encoded
};

/// A NIST ECDSA signature as the big-endian pair `(r, s)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureBytes {
  /// The ECDSA `r` scalar.
  pub r: [u8; FIELD_BYTES],
  /// The ECDSA `s` scalar.
  pub s: [u8; FIELD_BYTES],
}

impl SignatureBytes {
  /// Decodes the canonical scalar pair.
  pub fn signature(&self) -> Result<Signature, ecdsa::Error> {
    Signature::from_scalars(self.r, self.s)
  }
}

impl From<Signature> for SignatureBytes {
  fn from(signature: Signature) -> Self {
    let (r, s) = signature.split_bytes();
    Self {
      r: r.into(),
      s: s.into(),
    }
  }
}
