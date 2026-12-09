//! Credential schemes that certify an identifier and credential key.

/// Minimal ISO/IEC 18013-5 mdoc credentials.
pub mod mdoc;
/// Issuer signature over a Poseidon digest of the certified pair.
pub mod poseidon_ecdsa;

use super::profile::Fp;
use nova_snark::frontend::{num::AllocatedNum, Boolean, ConstraintSystem, SynthesisError};

use super::types::{AuthDictError, Did, PublicKey};

/// The credential scheme used when no scheme is specified explicitly.
pub type DefaultCredential = poseidon_ecdsa::PoseidonEcdsaCredential;

/// Compatibility alias for [`DefaultCredential`].
#[deprecated(note = "use DefaultCredential")]
pub type ActiveCredential = DefaultCredential;

/// The pair a credential certifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialClaims {
  /// Certified identifier.
  pub did: Did,
  /// Credential key entitled to authorize writes under that identifier.
  pub credential_key: PublicKey,
}

/// In-circuit form of [`CredentialClaims`], in the field encoding the protocol hashes consume.
#[derive(Clone)]
pub struct AllocatedCredentialClaims {
  /// High 128-bit limb of the identifier.
  pub did_hi: AllocatedNum<Fp>,
  /// Low 128-bit limb of the identifier.
  pub did_lo: AllocatedNum<Fp>,
  /// Credential-key x-coordinate.
  pub credential_key_x: AllocatedNum<Fp>,
  /// Credential-key y-coordinate.
  pub credential_key_y: AllocatedNum<Fp>,
}

/// A credential format, its host-side checks, and its in-circuit verification gadget.
pub trait CredentialScheme: Clone + Send + Sync + 'static {
  /// Host representation of an issued credential.
  type Credential: Clone + core::fmt::Debug + Send + Sync;

  /// Identifies the scheme inside the parameter commitment, so a deployment binds its choice.
  const SCHEME_TAG: u64;

  /// Reads the certified pair without checking the issuer's endorsement of it.
  fn claims(credential: &Self::Credential) -> Result<CredentialClaims, AuthDictError>;

  /// Checks the issuer's endorsement natively, as the operator does before folding a first write.
  fn verify(
    credential: &Self::Credential,
    issuer: PublicKey,
  ) -> Result<CredentialClaims, AuthDictError>;

  /// Builds a credential carrying `claims` under an endorsement no issuer made, the witness a
  /// later write's ungated credential constraints take.
  fn unendorsed(claims: CredentialClaims) -> Self::Credential;

  /// Allocates the certified pair and accepts the issuer's endorsement of it where `endorsed`.
  fn synthesize<CS: ConstraintSystem<Fp>>(
    cs: CS,
    credential: &Self::Credential,
    issuer_x: &AllocatedNum<Fp>,
    issuer_y: &AllocatedNum<Fp>,
    endorsed: &Boolean,
  ) -> Result<AllocatedCredentialClaims, SynthesisError>;
}
