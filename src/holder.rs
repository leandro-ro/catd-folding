//! Holder-side write authorization and confirmation.

use super::profile::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use super::profile::Fp;

use super::{
  credential::{CredentialClaims, CredentialScheme},
  encoding::public_key_to_fields,
  hash::{credential_key_commitment, prehash, write_digest},
  head::VerifiedHead,
  lookup::{verify_lookup, LookupProof, LookupResult},
  operator::WriteRequest,
  types::{AuthDictError, CredentialSalt, Did, E2eeKey},
};

/// The complete record a write requests, retained by the holder for confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldRecord {
  /// Identifier the record is written under.
  pub did: Did,
  /// Commitment to the credential key that authorized the write.
  pub credential_commitment: Fp,
  /// Application value the write installs.
  pub e2ee_key: E2eeKey,
  /// Version the write installs.
  pub version: u64,
}

/// Produces an authorized write request for `new_key` at `version` of `claims.did`, signed over
/// the paper-aligned holder digest `(delta, did_hi, did_lo, kappa, e2ee_hi, e2ee_lo, version)`;
/// returns the request and the record the holder retains for confirmation. `version` is the
/// holder's claim — 1 on a first write, the successor of its last confirmed version later — and
/// the server derives the installed version from the dictionary, so a mismatch fails the
/// signature check. `credential` carries the endorsement a first write needs and is `None` later;
/// the publication bit is the server's decision, not part of the request.
/// Sample `credential_salt` uniformly with a cryptographic RNG before the first write to an entry
/// in a deployment, retain it for later writes, and share it only with the operator.
pub fn authorize<C: CredentialScheme>(
  holder: &SigningKey,
  delta: Fp,
  claims: CredentialClaims,
  credential: Option<C::Credential>,
  credential_salt: CredentialSalt,
  new_key: E2eeKey,
  version: u64,
) -> Result<(WriteRequest<C>, HeldRecord), AuthDictError> {
  let (x, y) = public_key_to_fields(claims.credential_key)?;
  let credential_commitment = credential_key_commitment(x, y, credential_salt);
  let signature: Signature = holder
    .sign_prehash(&prehash(write_digest(
      delta,
      claims.did,
      credential_commitment,
      new_key,
      version,
    )))
    .map_err(|_| AuthDictError::InvalidSignature)?;
  Ok((
    WriteRequest {
      claims,
      credential,
      credential_salt,
      new_key,
      holder_signature: signature.into(),
    },
    HeldRecord {
      did: claims.did,
      credential_commitment,
      e2ee_key: new_key,
      version,
    },
  ))
}

/// Confirms a write against an accepted checkpoint: verifies the lookup under the checkpoint's
/// dictionary root and accepts only an exact match of the complete requested record.
pub fn confirm_write(
  checkpoint: &VerifiedHead,
  record: &HeldRecord,
  proof: &LookupProof,
) -> Result<(), AuthDictError> {
  match verify_lookup(checkpoint.root, checkpoint.tree_depth, record.did, proof)? {
    LookupResult::Present {
      credential_commitment,
      e2ee_key,
      version,
    } if credential_commitment == record.credential_commitment
      && e2ee_key == record.e2ee_key
      && version == record.version =>
    {
      Ok(())
    }
    _ => Err(AuthDictError::Unconfirmed),
  }
}
