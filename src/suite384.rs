//! CATD on Tom/Jerry-384 with P-384 signatures.
//!
//! A checkpoint can only be verified with parameters for its own suite.
//! ```compile_fail,E0308
//! use auth_dict_via_folding::{suite256, suite384};
//! fn verify(head: &suite384::head::Head, params: &suite256::nova::SystemParameters) {
//!     head.verify(params).unwrap();
//! }
//! ```
#![allow(
  clippy::duplicate_mod,
  reason = "The two compile-time suites instantiate the same CATD source with distinct field and proof types."
)]

#[path = "protocol.rs"]
mod protocol;
pub use protocol::*;

mod profile {
  pub use crate::gadgets::ecdsa::{
    ecdsa_p384_verify_standard as verify_signature,
    ecdsa_p384_verify_standard_gated as verify_signature_gated,
  };
  pub(crate) use crate::gadgets::sha384::sha384 as issuer_signature_hash_circuit;
  pub use halo2curves::jerry384::Fp;
  pub use nova_snark::provider::{Jerry384Engine as JerryEngine, T384Engine as TomEngine};
  pub use p384::ecdsa;
  pub use sha2::Sha384 as IssuerSignatureHash;
  #[cfg(test)]
  pub fn order_bytes() -> [u8; FIELD_BYTES] {
    use p384::elliptic_curve::{bigint::Encoding, Curve};
    p384::NistP384::ORDER.to_be_bytes()
  }
  pub const FIELD_BYTES: usize = Fp::SIZE;
  pub const MAX_KEY: [u64; Fp::NUM_LIMBS] = [
    0x0000_0000_ffff_fffe,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    u64::MAX,
    u64::MAX,
    u64::MAX,
  ];
  pub const COSE_CURVE: usize = 2;
  pub const PROTECTED: [u8; 4] = [0xa1, 1, 0x38, 0x22];
  pub const PARAMETER_SUITE_ID: Option<u64> = Some(384);
  pub mod key_names {
    pub use super::super::types::{PublicKey as P384PublicKey, SignatureBytes as P384Signature};
  }
}
