//! The underlying Poseidon sponge code is ported from <https://github.com/argumentcomputer/neptune>.
use ff::PrimeField;
use num_bigint::BigUint;
use num_integer::Integer;
use serde::{Deserialize, Serialize};

mod circuit2;
mod circuit2_witness;
mod hash_type;
mod matrix;
mod mds;
mod poseidon_inner;
mod preprocessing;
mod round_constants;
mod round_numbers;
mod serde_impl;
mod sponge;

pub use circuit2::Elt;
pub(crate) use poseidon_inner::Arity;
pub use poseidon_inner::PoseidonConstants;
use round_constants::generate_constants;
pub use sponge::{
  api::{IOPattern, SpongeAPI, SpongeOp},
  circuit::SpongeCircuit,
  vanilla::{Mode::Simplex, Sponge, SpongeTrait},
};

/// The strength of the Poseidon hash function
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strength {
  /// Standard strength
  Standard,
  /// Strengthened strength
  Strengthened,
}

const DEFAULT_STRENGTH: Strength = Strength::Standard;

fn round_numbers<F: PrimeField>(
  arity: usize,
  strength: &Strength,
  alpha: SboxAlpha,
) -> (usize, usize) {
  let width = arity + 1;
  let (full, partial) = if F::NUM_BITS <= 256 && alpha == SboxAlpha::Five {
    // Preserve the deployed quintic parameters and public-parameter digests.
    round_numbers::legacy_calc_round_numbers(width, true)
  } else {
    round_numbers::calc_round_numbers(width, alpha.exponent(), F::NUM_BITS, true)
  };
  match strength {
    Strength::Standard => (full, partial),
    Strength::Strengthened => (full, (partial * 5).div_ceil(4)),
  }
}

const FIELD: u8 = 1; // Gf(p)

/// Supported positive Poseidon S-box exponents.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SboxAlpha {
  /// The map `x -> x^5`.
  Five,
  /// The map `x -> x^7`.
  Seven,
}

impl SboxAlpha {
  pub(crate) fn for_field<F: PrimeField>() -> Self {
    let modulus = F::MODULUS.strip_prefix("0x").unwrap_or(F::MODULUS);
    let modulus =
      BigUint::parse_bytes(modulus.as_bytes(), 16).expect("field modulus is hexadecimal");
    let modulus_minus_one = modulus - BigUint::from(1u8);
    if modulus_minus_one.gcd(&BigUint::from(5u8)) == BigUint::from(1u8) {
      Self::Five
    } else {
      assert_eq!(
        modulus_minus_one.gcd(&BigUint::from(7u8)),
        BigUint::from(1u8),
        "Poseidon requires an invertible supported S-box"
      );
      Self::Seven
    }
  }

  pub(crate) const fn exponent(self) -> usize {
    match self {
      Self::Five => 5,
      Self::Seven => 7,
    }
  }

  pub(crate) const fn constraint_cost(self) -> usize {
    match self {
      Self::Five => 3,
      Self::Seven => 4,
    }
  }

  const fn grain_code(self) -> u8 {
    match self {
      Self::Five => 1,
      Self::Seven => 3,
    }
  }
}

fn round_constants<F: PrimeField>(arity: usize, strength: &Strength, alpha: SboxAlpha) -> Vec<F> {
  let t = arity + 1;

  let (full_rounds, partial_rounds) = round_numbers::<F>(arity, strength, alpha);

  let r_f = full_rounds as u16;
  let r_p = partial_rounds as u16;

  let fr_num_bits = F::NUM_BITS;
  let field_size = {
    assert!(fr_num_bits <= u32::from(u16::MAX));
    // It's safe to convert to u16 for compatibility with other types.
    fr_num_bits as u16
  };

  generate_constants::<F>(FIELD, alpha.grain_code(), field_size, t as u16, r_f, r_p)
}

pub(crate) fn power_s_box<F: PrimeField>(
  l: &mut F,
  pre_add: Option<&F>,
  post_add: Option<&F>,
  alpha: SboxAlpha,
) {
  if let Some(x) = pre_add {
    l.add_assign(x);
  }
  let base = *l;
  let squared = base.square();
  match alpha {
    SboxAlpha::Five => {
      *l = squared.square() * base;
    }
    SboxAlpha::Seven => {
      *l = (squared * base).square() * base;
    }
  }
  if let Some(x) = post_add {
    l.add_assign(x);
  }
}

#[derive(Debug, Clone)]
/// Possible error states for the hashing.
pub enum PoseidonError {}

#[cfg(test)]
mod tests {
  use super::*;
  use ff::Field;
  use halo2curves::{
    secp256r1::Fp as P256Fp,
    t256::Fp as Tom256Fp,
    t384::{Fp as Tom384Fp, Fq as Jerry384Fp},
  };

  fn assert_first_constant<F: PrimeField>(expected_be: &str) {
    let alpha = SboxAlpha::for_field::<F>();
    let constant = round_constants::<F>(2, &Strength::Standard, alpha)[0];
    let mut expected = hex::decode(expected_be).unwrap();
    expected.reverse();
    assert_eq!(constant.to_repr().as_ref(), expected);
  }

  #[test]
  fn cycle_fields_select_permuting_exponents() {
    assert_eq!(SboxAlpha::for_field::<P256Fp>(), SboxAlpha::Seven);
    assert_eq!(SboxAlpha::for_field::<Tom256Fp>(), SboxAlpha::Five);
    assert_eq!(SboxAlpha::for_field::<Tom384Fp>(), SboxAlpha::Seven);
    assert_eq!(SboxAlpha::for_field::<Jerry384Fp>(), SboxAlpha::Five);
  }

  #[test]
  fn p256_quintic_is_not_a_permutation() {
    let modulus = P256Fp::MODULUS
      .strip_prefix("0x")
      .unwrap_or(P256Fp::MODULUS);
    let modulus = BigUint::parse_bytes(modulus.as_bytes(), 16).unwrap();
    let exponent = (modulus - BigUint::from(1u8)) / BigUint::from(5u8);
    let zeta = P256Fp::MULTIPLICATIVE_GENERATOR.pow_vartime(exponent.to_u64_digits());
    let x = P256Fp::from(42);
    assert_ne!(zeta, P256Fp::ONE);
    assert_ne!(x, x * zeta);
    assert_eq!(x.pow_vartime([5]), (x * zeta).pow_vartime([5]));
  }

  #[test]
  fn independent_grain_vectors_match() {
    assert_first_constant::<P256Fp>(
      "de75d988fc36adc8cb098c092c1680dc99fb6aa1dc4c1ff2da83aacfd87b933c",
    );
    assert_first_constant::<Tom256Fp>(
      "b9d410791659fcc1401750ee27e728733309cfcfcffdcfc2a07785b8aade5319",
    );
    assert_first_constant::<Tom384Fp>(
      "b39f82a9b23493f04a6615813dd66b3bf20e162db83bb6d8748214894e2f5819487a73aed2415099fcea023a31a5ed13",
    );
    assert_first_constant::<Jerry384Fp>(
      "9e4b9899d16ba76893ece2ff4444289cfb8f90b7f83f028d6ea5044a686a4e82d8ada1e1c5a1309c5f323b1405ef790d",
    );
  }
}
