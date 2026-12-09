//! Canonical conversions between protocol bytes and the suite field.

use super::profile::{Fp, FIELD_BYTES};
use ff::PrimeField;
use nova_snark::frontend::{AllocatedBit, ConstraintSystem, SynthesisError};

use super::types::{AuthDictError, Did, E2eeKey, PublicKey, SignatureBytes};
use crate::gadgets::encoding::alloc_bytes_be;

/// Converts a canonical big-endian base-field encoding.
pub fn fp_from_be_bytes(bytes: &[u8; FIELD_BYTES]) -> Result<Fp, AuthDictError> {
  let mut encoded = *bytes;
  encoded.reverse();
  Option::from(Fp::from_repr(encoded.into())).ok_or(AuthDictError::InvalidEncoding)
}

/// Converts a base-field element to canonical big-endian bytes.
pub fn fp_to_be_bytes(value: &Fp) -> [u8; FIELD_BYTES] {
  let mut bytes: [u8; FIELD_BYTES] = value.to_repr().into();
  bytes.reverse();
  bytes
}

/// Packs a big-endian 16-byte string into the base field without reduction.
pub fn limb_from_be_bytes(bytes: &[u8; 16]) -> Fp {
  Fp::from_u128(u128::from_be_bytes(*bytes))
}

/// Unpacks a 128-bit field limb to a big-endian 16-byte string.
pub fn limb_to_be_bytes(value: &Fp) -> Result<[u8; 16], AuthDictError> {
  let bytes = fp_to_be_bytes(value);
  if bytes[..FIELD_BYTES - 16].iter().any(|byte| *byte != 0) {
    return Err(AuthDictError::InvalidEncoding);
  }
  Ok(
    bytes[FIELD_BYTES - 16..]
      .try_into()
      .expect("slice has 16 bytes"),
  )
}

/// Packs a DID into its high and low 128-bit field limbs.
pub fn did_to_limbs(did: Did) -> [Fp; 2] {
  bytes32_to_limbs(did.0)
}

/// Packs an opaque E2EE key into its high and low 128-bit field limbs.
pub fn e2ee_key_to_limbs(key: E2eeKey) -> [Fp; 2] {
  bytes32_to_limbs(key.0)
}

/// Reconstructs an opaque E2EE key from high and low 128-bit field limbs.
pub fn e2ee_key_from_limbs(limbs: [Fp; 2]) -> Result<E2eeKey, AuthDictError> {
  Ok(E2eeKey(limbs_to_bytes32(limbs)?))
}

/// Converts a protocol public key to native field coordinates.
pub fn public_key_to_fields(key: PublicKey) -> Result<(Fp, Fp), AuthDictError> {
  Ok((fp_from_be_bytes(&key.x)?, fp_from_be_bytes(&key.y)?))
}

/// Allocates the big-endian wire scalars in the bit order the ECDSA circuit consumes.
pub(crate) fn signature_bits_le<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  signature: &SignatureBytes,
) -> Result<[Vec<AllocatedBit>; 2], SynthesisError> {
  let mut scalar = |name, bytes: &[u8]| -> Result<_, SynthesisError> {
    let mut bits = alloc_bytes_be(cs.namespace(|| name), bytes)?;
    bits.reverse();
    Ok(bits)
  };
  Ok([scalar("r", &signature.r)?, scalar("s", &signature.s)?])
}

fn bytes32_to_limbs(bytes: [u8; 32]) -> [Fp; 2] {
  [
    limb_from_be_bytes(bytes[..16].try_into().expect("slice has 16 bytes")),
    limb_from_be_bytes(bytes[16..].try_into().expect("slice has 16 bytes")),
  ]
}

fn limbs_to_bytes32(limbs: [Fp; 2]) -> Result<[u8; 32], AuthDictError> {
  let mut bytes = [0u8; 32];
  bytes[..16].copy_from_slice(&limb_to_be_bytes(&limbs[0])?);
  bytes[16..].copy_from_slice(&limb_to_be_bytes(&limbs[1])?);
  Ok(bytes)
}

#[cfg(test)]
mod tests {
  use super::*;
  use ff::Field;
  use rand_core::OsRng;

  #[test]
  fn encodings_round_trip() {
    for _ in 0..16 {
      let fp = Fp::random(OsRng);
      assert_eq!(fp_from_be_bytes(&fp_to_be_bytes(&fp)).unwrap(), fp);
    }
    let did = Did([0x91; 32]);
    assert_eq!(did_to_limbs(did), bytes32_to_limbs(did.0));
    let key = E2eeKey([0xa7; 32]);
    assert_eq!(e2ee_key_from_limbs(e2ee_key_to_limbs(key)).unwrap(), key);
  }
}
