//! Concrete types selected for this benchmark binary.
#[cfg(not(feature = "bench-384"))]
mod selected {
  pub use auth_dict_via_folding::{
    gadgets::ecdsa::ecdsa_p256_verify as verify_inverse, suite256 as suite,
  };
  pub use halo2curves::secp256r1::Fp;
  pub use p256::{self as nist, NistP256 as Nist};
  pub const TOM_JERRY: &str = "tom-jerry";
  pub const PALLAS_VESTA: &str = "pallas-vesta";
}
#[cfg(feature = "bench-384")]
mod selected {
  pub use auth_dict_via_folding::{
    gadgets::ecdsa::ecdsa_p384_verify as verify_inverse, suite384 as suite,
  };
  pub use halo2curves::jerry384::Fp;
  pub use p384::{self as nist, NistP384 as Nist};
  pub const TOM_JERRY: &str = "tom-jerry-384";
  pub const PALLAS_VESTA: &str = "pallas-vesta-p384";
}

pub use selected::*;
