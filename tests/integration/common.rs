//! Shared integration-test fixtures and signing helpers.
#![allow(dead_code)]

use std::sync::Arc;

use auth_dict_via_folding::{
  credential::{poseidon_ecdsa::PoseidonEcdsaCredential, CredentialClaims},
  lookup::LookupProof,
  nova::{SystemConfig, SystemParameters},
  operator::{Operator, WriteRequest},
  types::{Did, E2eeKey, P256PublicKey, P256Signature},
};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey, VerifyingKey};
use rand_core::OsRng;

/// Small depth that keeps folding cheap; capacity is 15 identifiers.
pub const DEPTH: usize = 4;
/// The nonce of the fixture deployment.
pub const NONCE: [u8; 32] = [7; 32];

pub fn public_key(key: &VerifyingKey) -> P256PublicKey {
  key.into()
}

pub fn sign(key: &SigningKey, digest: [u8; 32]) -> P256Signature {
  let signature: Signature = key.sign_prehash(&digest).unwrap();
  signature.into()
}

/// A running deployment: the parameters, the issuer that certifies credentials, and one
/// operator that folds writes.
pub struct Deployment {
  pub parameters: Arc<SystemParameters>,
  pub issuer: SigningKey,
  pub operator: Operator,
}

impl Deployment {
  pub fn new() -> Self {
    Self::with_nonce(NONCE)
  }

  /// A deployment differing only by nonce, so another deployment identifier.
  pub fn with_nonce(nonce: [u8; 32]) -> Self {
    let issuer = SigningKey::random(&mut OsRng);
    let parameters = Arc::new(
      SystemParameters::<PoseidonEcdsaCredential>::setup(
        SystemConfig {
          tree_depth: DEPTH,
          nonce,
        },
        public_key(issuer.verifying_key()),
      )
      .unwrap(),
    );
    let operator = Operator::new(parameters.clone()).unwrap();
    Self {
      parameters,
      issuer,
      operator,
    }
  }

  /// Another operator on this deployment, folding its own history from genesis.
  pub fn fork(&self) -> Operator {
    Operator::new(self.parameters.clone()).unwrap()
  }

  /// A correctly signed write request for `operator`'s state; the issuer credential is attached
  /// iff `did` has no entry, which is also the only case the relation accepts one in.
  pub fn request(
    &self,
    operator: &Operator,
    holder: &SigningKey,
    did: Did,
    value: E2eeKey,
  ) -> WriteRequest {
    let claims = CredentialClaims {
      did,
      credential_key: public_key(holder.verifying_key()),
    };
    let credential_salt = [did.0[0]; 16];
    let digest = operator
      .write_prehash(claims, credential_salt, value)
      .unwrap();
    let credential = match operator.lookup_proof(did).unwrap() {
      LookupProof::Absent(_) => Some(PoseidonEcdsaCredential::issue(
        &self.issuer,
        did,
        claims.credential_key,
      )),
      LookupProof::Present(_) => None,
    };
    WriteRequest {
      claims,
      credential,
      credential_salt,
      new_key: value,
      holder_signature: sign(holder, digest),
    }
  }

  /// Authorizes and applies one write through this deployment's operator.
  pub fn write(&mut self, holder: &SigningKey, did: Did, value: E2eeKey, publish: bool) {
    let request = self.request(&self.operator, holder, did, value);
    self.operator.write(request, publish).unwrap();
  }
}
