//! ECDSA credentials over a Poseidon hash of the identifier and credential key.

use super::super::profile::ecdsa::{
  signature::hazmat::{PrehashSigner, PrehashVerifier},
  Signature, SigningKey,
};
use super::super::profile::{verify_signature_gated, Fp, JerryEngine};
use nova_snark::frontend::{
  gadgets::poseidon::Elt, num::AllocatedNum, Boolean, ConstraintSystem, SynthesisError,
};

use super::super::{
  encoding::{did_to_limbs, public_key_to_fields, signature_bits_le},
  gadgets::{
    encoding::{boolean_to_bit, enforce_bit_width},
    poseidon::{hash_circuit, CREDENTIAL_DOMAIN},
  },
  hash::{credential_digest, prehash},
  types::{AuthDictError, Did, PublicKey, SignatureBytes, SCALAR_ONE},
};

use super::{AllocatedCredentialClaims, CredentialClaims, CredentialScheme};

/// Width of each identifier limb, so the two limbs encode the identifier unambiguously.
const DID_LIMB_BITS: usize = 128;

/// An identifier and a credential key, signed by the issuer over their Poseidon digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoseidonEcdsaCredential {
  /// Certified identifier.
  pub did: Did,
  /// Certified credential key.
  pub credential_key: PublicKey,
  /// Issuer signature over [`super::super::hash::credential_digest`] of the two.
  pub issuer_signature: SignatureBytes,
}

impl PoseidonEcdsaCredential {
  /// Issues a credential certifying `did` for `credential_key`.
  pub fn issue(issuer: &SigningKey, did: Did, credential_key: PublicKey) -> Self {
    let digest = Self::digest(did, credential_key).expect("a validated key has field coordinates");
    let signature: Signature = issuer
      .sign_prehash(&prehash(digest))
      .expect("signing a full-width prehash never fails");
    Self {
      did,
      credential_key,
      issuer_signature: signature.into(),
    }
  }

  /// Returns the digest an issuer signs for this pair.
  pub fn digest(did: Did, credential_key: PublicKey) -> Result<Fp, AuthDictError> {
    Ok(credential_digest(
      did,
      public_key_to_fields(credential_key)?,
    ))
  }
}

impl CredentialScheme for PoseidonEcdsaCredential {
  type Credential = Self;

  const SCHEME_TAG: u64 = 1;

  fn claims(credential: &Self) -> Result<CredentialClaims, AuthDictError> {
    // Reject coordinates the field encoding cannot carry, so the circuit and the host agree.
    public_key_to_fields(credential.credential_key)?;
    credential.credential_key.verifying_key()?;
    Ok(CredentialClaims {
      did: credential.did,
      credential_key: credential.credential_key,
    })
  }

  fn verify(credential: &Self, issuer: PublicKey) -> Result<CredentialClaims, AuthDictError> {
    let claims = Self::claims(credential)?;
    let digest = Self::digest(credential.did, credential.credential_key)?;
    let issuer = issuer.verifying_key()?;
    let signature = credential
      .issuer_signature
      .signature()
      .map_err(|_| AuthDictError::InvalidEncoding)?;
    issuer
      .verify_prehash(&prehash(digest), &signature)
      .map_err(|_| AuthDictError::InvalidSignature)?;
    Ok(claims)
  }

  fn unendorsed(claims: CredentialClaims) -> Self {
    // `r = s = 1` keeps every constraint the gadget leaves ungated satisfiable: both scalars are
    // in range and nonzero, and `R = zG + Q` is a point of the curve.
    Self {
      did: claims.did,
      credential_key: claims.credential_key,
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
    let [did_hi_value, did_lo_value] = did_to_limbs(credential.did);
    let (key_x_value, key_y_value) = public_key_to_fields(credential.credential_key)
      .map_err(|_| SynthesisError::Unsatisfiable("credential key is not canonical".to_owned()))?;

    let did_hi = AllocatedNum::alloc(cs.namespace(|| "did high limb"), || Ok(did_hi_value))?;
    let did_lo = AllocatedNum::alloc(cs.namespace(|| "did low limb"), || Ok(did_lo_value))?;
    enforce_bit_width(
      cs.namespace(|| "did high limb width"),
      &did_hi,
      DID_LIMB_BITS,
    )?;
    enforce_bit_width(
      cs.namespace(|| "did low limb width"),
      &did_lo,
      DID_LIMB_BITS,
    )?;
    let credential_key_x =
      AllocatedNum::alloc(cs.namespace(|| "credential key x"), || Ok(key_x_value))?;
    let credential_key_y =
      AllocatedNum::alloc(cs.namespace(|| "credential key y"), || Ok(key_y_value))?;

    let digest = hash_circuit(
      cs.namespace(|| "credential digest"),
      CREDENTIAL_DOMAIN,
      &[
        Elt::Allocated(did_hi.clone()),
        Elt::Allocated(did_lo.clone()),
        Elt::Allocated(credential_key_x.clone()),
        Elt::Allocated(credential_key_y.clone()),
      ],
    )?;
    let digest_bits = digest
      .to_bits_le_strict(cs.namespace(|| "credential digest bits"))?
      .iter()
      .enumerate()
      .map(|(i, bit)| boolean_to_bit(cs.namespace(|| format!("digest bit {i}")), bit))
      .collect::<Result<Vec<_>, _>>()?;

    let [r_bits, s_bits] = signature_bits_le(
      cs.namespace(|| "issuer signature scalars"),
      &credential.issuer_signature,
    )?;
    verify_signature_gated::<JerryEngine, _>(
      cs.namespace(|| "issuer signature"),
      issuer_x,
      issuer_y,
      &r_bits,
      &s_bits,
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

#[cfg(test)]
mod tests {
  use super::*;
  use nova_snark::frontend::test_cs::TestConstraintSystem;
  use rand_core::OsRng;

  fn key_pair() -> (SigningKey, PublicKey) {
    let signing = SigningKey::random(&mut OsRng);
    let public = PublicKey::from(signing.verifying_key());
    (signing, public)
  }

  fn synthesize(
    credential: &PoseidonEcdsaCredential,
    issuer: PublicKey,
    endorsed: bool,
  ) -> TestConstraintSystem<Fp> {
    let mut cs = TestConstraintSystem::<Fp>::new();
    let (issuer_x_value, issuer_y_value) = public_key_to_fields(issuer).unwrap();
    let issuer_x = AllocatedNum::alloc(cs.namespace(|| "issuer x"), || Ok(issuer_x_value)).unwrap();
    let issuer_y = AllocatedNum::alloc(cs.namespace(|| "issuer y"), || Ok(issuer_y_value)).unwrap();
    PoseidonEcdsaCredential::synthesize(
      cs.namespace(|| "credential"),
      credential,
      &issuer_x,
      &issuer_y,
      &Boolean::constant(endorsed),
    )
    .unwrap();
    cs
  }

  #[test]
  fn issued_credentials_verify_natively_and_in_circuit() {
    let (issuer_signing, issuer) = key_pair();
    let (_, credential_key) = key_pair();
    let did = Did([0x42; 32]);
    let credential = PoseidonEcdsaCredential::issue(&issuer_signing, did, credential_key);

    let claims = PoseidonEcdsaCredential::verify(&credential, issuer).unwrap();
    assert_eq!(claims.did, did);
    assert_eq!(claims.credential_key, credential_key);

    let cs = synthesize(&credential, issuer, true);
    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  }

  #[test]
  fn invalid_credentials_are_rejected() {
    let (issuer_signing, issuer) = key_pair();
    let credential = PoseidonEcdsaCredential::issue(&issuer_signing, Did([0x42; 32]), key_pair().1);

    let mut off_curve = credential;
    off_curve.credential_key = PublicKey {
      x: [0; super::super::super::profile::FIELD_BYTES],
      y: [0; super::super::super::profile::FIELD_BYTES],
    };
    assert_eq!(
      PoseidonEcdsaCredential::claims(&off_curve),
      Err(AuthDictError::InvalidEncoding)
    );
    assert_eq!(
      PoseidonEcdsaCredential::verify(&off_curve, issuer),
      Err(AuthDictError::InvalidEncoding)
    );

    let mut repointed = credential;
    repointed.did = Did([0x43; 32]);
    assert_eq!(
      PoseidonEcdsaCredential::verify(&repointed, issuer),
      Err(AuthDictError::InvalidSignature)
    );
    assert!(!synthesize(&repointed, issuer, true).is_satisfied());
  }

  #[test]
  fn an_unendorsed_credential_satisfies_the_circuit_only_where_it_is_not_endorsed() {
    let (_, issuer) = key_pair();
    let (_, credential_key) = key_pair();
    let credential = PoseidonEcdsaCredential::unendorsed(CredentialClaims {
      did: Did([0x42; 32]),
      credential_key,
    });

    let permitted = synthesize(&credential, issuer, false);
    assert!(
      permitted.is_satisfied(),
      "{:?}",
      permitted.which_is_unsatisfied()
    );
    assert!(!synthesize(&credential, issuer, true).is_satisfied());
  }

  #[test]
  fn endorsement_does_not_change_the_shape() {
    let (issuer_signing, issuer) = key_pair();
    let (_, credential_key) = key_pair();
    let did = Did([0x42; 32]);
    let endorsed = PoseidonEcdsaCredential::issue(&issuer_signing, did, credential_key);
    let unendorsed = PoseidonEcdsaCredential::unendorsed(CredentialClaims {
      did,
      credential_key,
    });
    assert_eq!(
      synthesize(&endorsed, issuer, true).num_constraints(),
      synthesize(&unendorsed, issuer, false).num_constraints()
    );
  }
}
