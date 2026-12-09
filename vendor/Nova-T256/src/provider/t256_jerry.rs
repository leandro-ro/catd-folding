//! Nova provider for the Tom/Jerry prime-order curve cycles.
use crate::{
  impl_traits,
  provider::{
    msm::{msm, msm_small, msm_small_with_max_num_bits},
    traits::{DlogGroup, DlogGroupExt},
  },
  traits::{Group, PrimeFieldExt, TranscriptReprTrait},
};
use digest::{ExtendableOutput, Update};
use ff::{FromUniformBytes, PrimeField};
use halo2curves::{
  group::{cofactor::CofactorCurveAffine, Curve, Group as AnotherGroup},
  jerry256::{Jerry256, Jerry256Affine},
  jerry384::{Jerry384, Jerry384Affine},
  t256::{T256Affine, T256},
  t384::{T384Affine, T384},
  CurveAffine, CurveExt,
};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{Num, ToPrimitive};
use rayon::prelude::*;
use sha3::Shake256;

/// Standard Tom-256 aliases.
pub mod t256 {
  pub use halo2curves::t256::{Fp as Base, Fq as Scalar, T256Affine as Affine, T256 as Point};
}

/// Standard Jerry-256 aliases.
pub mod jerry256 {
  pub use halo2curves::jerry256::{
    Fp as Base, Fq as Scalar, Jerry256 as Point, Jerry256Affine as Affine,
  };
}

/// Standard Tom-384 aliases.
pub mod t384 {
  pub use halo2curves::t384::{Fp as Base, Fq as Scalar, T384Affine as Affine, T384 as Point};
}

/// Standard Jerry-384 aliases.
pub mod jerry384 {
  pub use halo2curves::jerry384::{
    Fp as Base, Fq as Scalar, Jerry384 as Point, Jerry384Affine as Affine,
  };
}

impl_traits!(
  t256,
  T256,
  T256Affine,
  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
  "ffffffff0000000100000000000000017e72b42b30e7317793135661b1c4b117"
);

impl_traits!(
  jerry256,
  Jerry256,
  Jerry256Affine,
  "ffffffff0000000100000000000000017e72b42b30e7317793135661b1c4b117",
  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
);

impl_traits!(
  t384,
  T384,
  T384Affine,
  t384::Scalar::MODULUS.trim_start_matches("0x"),
  t384::Base::MODULUS.trim_start_matches("0x")
);
impl_traits!(
  jerry384,
  Jerry384,
  Jerry384Affine,
  jerry384::Scalar::MODULUS.trim_start_matches("0x"),
  jerry384::Base::MODULUS.trim_start_matches("0x")
);

#[cfg(test)]
mod tests {
  use super::*;
  use ff::PrimeField;

  /// Checks fixed `from_uniform_bytes` hash-to-curve vectors.
  fn check_h2c_vectors<C: CurveExt>(cases: &[(&[u8], &str, &str)]) {
    let hasher = C::hash_to_curve("from_uniform_bytes");
    for (message, x, y) in cases {
      let p = hasher(message).to_affine();
      let coordinates = p.coordinates().unwrap();
      assert_eq!(&format!("{:?}", coordinates.x()), x);
      assert_eq!(&format!("{:?}", coordinates.y()), y);
    }
  }

  #[test]
  fn test_jerry256_hash_to_curve_vectors() {
    let bytes_00_to_1f: Vec<u8> = (0u8..32).collect();
    #[rustfmt::skip]
    let cases: [(&[u8], &str, &str); 4] = [
      (
        b"",
        "0xce0a9c4ea66a58850b066e612319dbec512d9ab0e74342bf00173f2b4bd53b6b",
        "0xc407a68814b3f576e582a7b98e6f67bc807dc26ac9942fbee3fa6506536d11b0",
      ),
      (
        b"abc",
        "0x7d9391c88f7590002362a7691d71d427c1a8f5849dfbee0503e8504129a35dd8",
        "0x0a7bc331fd039ce4673b26b1d66a9e9f1c4dd418e1954ad1211251745ac48b51",
      ),
      (
        b"jerry256-test-vector",
        "0x74dcd35da820b647a71b3951ae5f98f4b73ed45edf916d7ba8ff35395e9adca8",
        "0x0d9f153e4302d3eb60ed7b4833d5ec95e86b71fb094b1111268c3e3039d528de",
      ),
      (
        &bytes_00_to_1f,
        "0x1c247714702ff2de6779c8ed12856b15e2a2a41b42ff609e464c3949c60101ae",
        "0x324ea657c8cdc37a6a1e4e338fcee995bf76575c56ea530cec1adce406ed7803",
      ),
    ];
    check_h2c_vectors::<jerry256::Point>(&cases);
  }

  #[test]
  fn test_t256_hash_to_curve_vectors() {
    let bytes_00_to_1f: Vec<u8> = (0u8..32).collect();
    #[rustfmt::skip]
    let cases: [(&[u8], &str, &str); 4] = [
      (
        b"",
        "0x7fa39d23a6df8060126e94a2ab77d89a42c5721d399a9e6fa44d0a6893f7a61d",
        "0x2947faaec3bd438aa6019b33096a1cb77859af87073375fbbb0e4941af210174",
      ),
      (
        b"abc",
        "0x349c148383063b577eae5d24a2e8416b3cfc80b5e941052c64ae54187eb4cb0e",
        "0x91d245dc1a7dde0ddff12c2c22f73074ec884a36df2ec3eaa240de21e6f97ac6",
      ),
      (
        b"jerry256-test-vector",
        "0xdd4f9b7e6bf91237d70f470f209c4415c8a4aed776a1ea715f3105be92c984e5",
        "0x3f1caa6b0fc615a86cc754624958f5df6f1f90a6735ced235f6019b1b72d9c56",
      ),
      (
        &bytes_00_to_1f,
        "0xd677ce4918dd3d88cd2cc826d9c1d4b09d90010fcd6dbcd89838d07d64db74c9",
        "0xe93309b0b8a24413d67799267a3be957f6c7d17d3542ff5537399d8d78e0929c",
      ),
    ];
    check_h2c_vectors::<t256::Point>(&cases);
  }

  /// Checks the Jerry-256 parameters and cycle relation.
  #[test]
  fn test_t256_jerry256_cycle_params() {
    let (a, b, order, base) = <jerry256::Point as Group>::group_params();
    assert_eq!(a, -jerry256::Base::from(3));
    assert_eq!(
      format!("{b:?}"),
      "0x2cdd09a8723361a77749f36302fe09a79ec56761e2e3edd12d14768f57a8e397"
    );

    // the cycle relation: each curve's order is the other curve's base-field modulus
    let (_, _, t256_order, t256_base) = <t256::Point as Group>::group_params();
    assert_eq!(order, t256_base);
    assert_eq!(base, t256_order);
    assert_eq!(
      format!("0x{}", order.to_str_radix(16)),
      <jerry256::Scalar as PrimeField>::MODULUS
    );
    assert_eq!(
      format!("0x{}", base.to_str_radix(16)),
      <jerry256::Base as PrimeField>::MODULUS
    );

    // the generator (x = 3, y as in the derivation document) is on the curve
    let (x, y, is_infinity) = <jerry256::Point as DlogGroup>::gen().to_coordinates();
    assert!(!is_infinity);
    assert_eq!(x, jerry256::Base::from(3));
    assert_eq!(
      format!("{y:?}"),
      "0x698e3fd821a7c568cacca91a44e6496f5c94348cca22df1cc838c72ee0bbc78a"
    );
    assert_eq!(y.square(), x.square() * x + a * x + b);
  }
}
