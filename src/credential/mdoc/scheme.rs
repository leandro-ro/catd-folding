//! Native and in-circuit verification for the minimal mdoc profile.

use super::super::super::profile::ecdsa::signature::hazmat::PrehashVerifier;
use super::super::super::profile::{
  issuer_signature_hash_circuit, verify_signature_gated, Fp, IssuerSignatureHash, JerryEngine,
};
use nova_snark::{
  frontend::{
    gadgets::sha256::sha256, num::AllocatedNum, Boolean, ConstraintSystem, SynthesisError,
  },
  gadgets::utils::le_bits_to_num,
};
use sha2::Digest;

use super::super::super::{
  credential::AllocatedCredentialClaims,
  encoding::{public_key_to_fields, signature_bits_le},
  gadgets::encoding::{alloc_bytes_be, boolean_to_bit},
  types::{AuthDictError, PublicKey, SignatureBytes, SCALAR_ONE},
};

use super::{
  cbor::{item, mso, signature_structure, CircuitByte},
  CredentialClaims, CredentialScheme, MinimalMdocCredential, ValidityDates, DEFAULT_DIGEST_ID,
};

pub(super) fn circuit_bytes<T: Clone + Into<Boolean>>(bits: &[T]) -> Vec<CircuitByte> {
  bits
    .chunks_exact(8)
    .map(|byte| std::array::from_fn(|i| byte[i].clone().into()))
    .collect()
}

pub(super) fn alloc_bytes<CS: ConstraintSystem<Fp>>(
  cs: CS,
  value: &[u8],
) -> Result<Vec<CircuitByte>, SynthesisError> {
  Ok(circuit_bytes(&alloc_bytes_be(cs, value)?))
}

pub(super) fn field_bytes<CS: ConstraintSystem<Fp>>(
  cs: CS,
  value: &AllocatedNum<Fp>,
) -> Result<Vec<CircuitByte>, SynthesisError> {
  let mut bits = value.to_bits_le_strict(cs)?;
  bits.reverse();
  Ok(circuit_bytes(&bits))
}

pub(super) fn hash_bytes<CS: ConstraintSystem<Fp>>(
  cs: CS,
  value: &[CircuitByte],
  hash: impl FnOnce(CS, &[Boolean]) -> Result<Vec<Boolean>, SynthesisError>,
) -> Result<Vec<CircuitByte>, SynthesisError> {
  let bits = value.iter().flatten().cloned().collect::<Vec<_>>();
  Ok(circuit_bytes(&hash(cs, &bits)?))
}

impl CredentialScheme for MinimalMdocCredential {
  type Credential = Self;

  const SCHEME_TAG: u64 = 2;

  fn claims(credential: &Self) -> Result<CredentialClaims, AuthDictError> {
    public_key_to_fields(credential.credential_key)?;
    credential.credential_key.verifying_key()?;
    Ok(CredentialClaims {
      did: credential.did,
      credential_key: credential.credential_key,
    })
  }

  fn verify(credential: &Self, issuer: PublicKey) -> Result<CredentialClaims, AuthDictError> {
    let claims = Self::claims(credential)?;
    let signature = credential
      .issuer_signature
      .signature()
      .map_err(|_| AuthDictError::InvalidSignature)?;
    issuer
      .verifying_key()?
      .verify_prehash(
        &IssuerSignatureHash::digest(credential.signature_structure()),
        &signature,
      )
      .map_err(|_| AuthDictError::InvalidSignature)?;
    Ok(claims)
  }

  fn unendorsed(claims: CredentialClaims) -> Self {
    Self {
      did: claims.did,
      credential_key: claims.credential_key,
      random: [0; 16],
      digest_id: DEFAULT_DIGEST_ID,
      validity: ValidityDates::fixed(),
      issuer_signature: SignatureBytes {
        r: SCALAR_ONE,
        s: SCALAR_ONE,
      },
    }
  }

  fn synthesize<CS: ConstraintSystem<Fp>>(
    mut cs: CS,
    credential: &Self,
    issuer_x: &AllocatedNum<Fp>,
    issuer_y: &AllocatedNum<Fp>,
    endorsed: &Boolean,
  ) -> Result<AllocatedCredentialClaims, SynthesisError> {
    let did_bits = alloc_bytes_be(cs.namespace(|| "identifier"), &credential.did.0)?;
    let did = circuit_bytes(&did_bits);
    let random = alloc_bytes(cs.namespace(|| "item random"), &credential.random)?;
    let digest_id = alloc_bytes(
      cs.namespace(|| "item digestID"),
      &credential.digest_id.to_be_bytes(),
    )?;
    let signed = alloc_bytes(cs.namespace(|| "signed date"), &credential.validity.signed)?;
    let valid_from = alloc_bytes(
      cs.namespace(|| "validFrom date"),
      &credential.validity.valid_from,
    )?;
    let valid_until = alloc_bytes(
      cs.namespace(|| "validUntil date"),
      &credential.validity.valid_until,
    )?;
    let did_hi = le_bits_to_num(
      cs.namespace(|| "identifier high limb"),
      &did_bits[..128].iter().rev().cloned().collect::<Vec<_>>(),
    )?;
    let did_lo = le_bits_to_num(
      cs.namespace(|| "identifier low limb"),
      &did_bits[128..].iter().rev().cloned().collect::<Vec<_>>(),
    )?;
    let (x, y) = public_key_to_fields(credential.credential_key)
      .map_err(|_| SynthesisError::Unsatisfiable("device key is not canonical".to_owned()))?;
    let credential_key_x = AllocatedNum::alloc(cs.namespace(|| "device key x"), || Ok(x))?;
    let credential_key_y = AllocatedNum::alloc(cs.namespace(|| "device key y"), || Ok(y))?;
    let key_x = field_bytes(cs.namespace(|| "device key x bytes"), &credential_key_x)?;
    let key_y = field_bytes(cs.namespace(|| "device key y bytes"), &credential_key_y)?;
    let item_digest = hash_bytes(
      cs.namespace(|| "IssuerSignedItemBytes hash"),
      &item(&random, &did, &digest_id),
      sha256,
    )?;
    let mso = mso(
      &item_digest,
      &key_x,
      &key_y,
      &digest_id,
      &signed,
      &valid_from,
      &valid_until,
    );
    let digest = hash_bytes(
      cs.namespace(|| "Sig_structure hash"),
      &signature_structure(&mso),
      issuer_signature_hash_circuit,
    )?;
    let digest_bits = digest
      .iter()
      .flatten()
      .rev()
      .enumerate()
      .map(|(i, bit)| boolean_to_bit(cs.namespace(|| format!("issuer digest bit {i}")), bit))
      .collect::<Result<Vec<_>, _>>()?;
    let [r, s] = signature_bits_le(
      cs.namespace(|| "issuer signature scalars"),
      &credential.issuer_signature,
    )?;
    verify_signature_gated::<JerryEngine, _>(
      cs.namespace(|| "issuer signature"),
      issuer_x,
      issuer_y,
      &r,
      &s,
      &digest_bits,
      endorsed,
    )?;
    Ok(AllocatedCredentialClaims {
      did_hi,
      did_lo,
      credential_key_x,
      credential_key_y,
    })
  }
}
