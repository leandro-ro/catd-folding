//! Minimal ISO/IEC 18013-5 mdoc credentials.

mod cbor;
mod scheme;
#[cfg(test)]
mod tests;

use super::super::profile::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use super::super::profile::{IssuerSignatureHash, PROTECTED};
use sha2::{Digest, Sha256};

use super::super::types::{AuthDictError, Did, PublicKey, SignatureBytes};

use super::{CredentialClaims, CredentialScheme};
use cbor::{item, mso, signature_structure, tagged, Cbor};

pub const DOC_TYPE: &str = "org.example.authdict.1";
pub const NAMESPACE: &str = "org.example.authdict";
pub const ELEMENT_IDENTIFIER: &str = "identifier";
pub const VALID_FROM: [u8; 20] = *b"2026-01-01T00:00:00Z";
pub const VALID_UNTIL: [u8; 20] = *b"2027-01-01T00:00:00Z";
pub const DEFAULT_DIGEST_ID: u32 = 1 << 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidityDates {
  pub signed: [u8; 20],
  pub valid_from: [u8; 20],
  pub valid_until: [u8; 20],
}

impl ValidityDates {
  pub fn fixed() -> Self {
    Self {
      signed: VALID_FROM,
      valid_from: VALID_FROM,
      valid_until: VALID_UNTIL,
    }
  }
}

#[derive(Clone, Debug)]
pub struct MinimalMdocCredential {
  pub did: Did,
  pub credential_key: PublicKey,
  pub random: [u8; 16],
  pub digest_id: u32,
  pub validity: ValidityDates,
  pub issuer_signature: SignatureBytes,
}

impl MinimalMdocCredential {
  pub fn issue(
    issuer: &SigningKey,
    did: Did,
    credential_key: PublicKey,
    random: [u8; 16],
  ) -> Result<Self, AuthDictError> {
    let mut credential = Self::unendorsed(CredentialClaims {
      did,
      credential_key,
    });
    credential.random = random;
    Self::claims(&credential)?;
    let signature: Signature = issuer
      .sign_prehash(&IssuerSignatureHash::digest(
        credential.signature_structure(),
      ))
      .map_err(|_| AuthDictError::InvalidSignature)?;
    credential.issuer_signature = signature.into();
    Ok(credential)
  }

  pub fn issuer_signed_item_bytes(&self) -> Vec<u8> {
    item(&self.random, &self.did.0, &self.digest_id.to_be_bytes())
  }

  pub fn mso_bytes(&self) -> Vec<u8> {
    mso(
      &Sha256::digest(self.issuer_signed_item_bytes()),
      &self.credential_key.x,
      &self.credential_key.y,
      &self.digest_id.to_be_bytes(),
      &self.validity.signed,
      &self.validity.valid_from,
      &self.validity.valid_until,
    )
  }

  pub fn signature_structure(&self) -> Vec<u8> {
    signature_structure(&self.mso_bytes())
  }

  pub fn issuer_auth(&self) -> Vec<u8> {
    let mut cbor = Cbor::new();
    cbor.head(4, 4);
    cbor.bytes(&PROTECTED);
    cbor.head(5, 0);
    cbor.bytes(&tagged(&self.mso_bytes()));
    let mut signature = self.issuer_signature.r.to_vec();
    signature.extend_from_slice(&self.issuer_signature.s);
    cbor.bytes(&signature);
    cbor.0
  }
}
