//! CATD on Tom/Jerry-256 with P-256 signatures.
#[path = "protocol.rs"]
mod protocol;
pub use protocol::*;

mod profile {
  pub use crate::gadgets::ecdsa::{
    ecdsa_p256_verify_standard as verify_signature,
    ecdsa_p256_verify_standard_gated as verify_signature_gated,
  };
  pub use halo2curves::secp256r1::Fp;
  pub use nova_snark::frontend::gadgets::sha256::sha256 as issuer_signature_hash_circuit;
  pub use nova_snark::provider::{Jerry256Engine as JerryEngine, T256Engine as TomEngine};
  pub use p256::ecdsa;
  pub use sha2::Sha256 as IssuerSignatureHash;
  #[cfg(test)]
  pub fn order_bytes() -> [u8; FIELD_BYTES] {
    use p256::elliptic_curve::{bigint::Encoding, Curve};
    p256::NistP256::ORDER.to_be_bytes()
  }
  pub const FIELD_BYTES: usize = Fp::SIZE;
  pub const MAX_KEY: [u64; Fp::NUM_LIMBS] = [
    0xffff_ffff_ffff_fffe,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
  ];
  pub const COSE_CURVE: usize = 1;
  pub const PROTECTED: [u8; 3] = [0xa1, 1, 0x26];
  // Preserve the deployed 256-bit parameter encoding.
  pub const PARAMETER_SUITE_ID: Option<u64> = None;
  pub mod key_names {
    pub use super::super::types::{PublicKey as P256PublicKey, SignatureBytes as P256Signature};
  }
}
