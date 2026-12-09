//! In-circuit P-256 and P-384 ECDSA verification in standard and inverse-scalar form.
//! Each verifier takes the full digest as little-endian bits. On Tom/Jerry-384, the
//! Tom scalar field is the P-384 coordinate field, so point operations are native.

use ff::PrimeField;
use halo2curves::{jerry384::Fp as Fp384, secp256r1::Fp};
use nova_snark::{
  frontend::{num::AllocatedNum, AllocatedBit, Boolean, ConstraintSystem, SynthesisError},
  gadgets::{
    ecc::{AllocatedPoint, AllocatedPointNonInfinity},
    utils::{alloc_zero, le_bits_to_num},
  },
  traits::{Engine, Group},
};

mod domain;
use domain::{p256_domain, p384_domain, Domain};

/// The indicator bit `[v < c]` for a constant `c`, ~2 constraints per bit (Vega, App. A).
/// `v_bits_le` must be the canonical (strict) decomposition, or the result is meaningless.
pub(crate) fn lt_const<Scalar, CS>(
  mut cs: CS,
  v_bits_le: &[Boolean],
  c_bits_le: &[bool],
) -> Result<Boolean, SynthesisError>
where
  Scalar: ff::PrimeField,
  CS: ConstraintSystem<Scalar>,
{
  assert_eq!(v_bits_le.len(), c_bits_le.len());

  let mut lt = Boolean::constant(false);
  for i in 0..v_bits_le.len() {
    if c_bits_le[i] {
      lt = Boolean::or(
        cs.namespace(|| format!("lt or not v_{i}")),
        &lt,
        &v_bits_le[i].not(),
      )?;
    } else {
      // a 1 bit of v where c has a 0 makes v > c on this prefix
      lt = Boolean::and(
        cs.namespace(|| format!("lt and not v_{i}")),
        &lt,
        &v_bits_le[i].not(),
      )?;
    }
  }

  Ok(lt)
}

fn generator_mul<E, CS>(
  mut cs: CS,
  domain: &Domain<E::Base>,
  bits: &[AllocatedBit],
) -> Result<AllocatedPoint<E>, SynthesisError>
where
  E: Engine,
  CS: ConstraintSystem<E::Base>,
{
  let width = E::Base::NUM_BITS as usize;
  assert_eq!(bits.len(), width);
  assert_eq!(E::GE::group_params().0, -E::Base::from(3));
  let zero = alloc_zero(cs.namespace(|| "zero"));
  let fixed = domain
    .constants
    .iter()
    .enumerate()
    .map(|(i, coordinates)| {
      AllocatedPoint::<E>::alloc_constant(
        cs.namespace(|| format!("constant {i}")),
        *coordinates,
        zero.clone(),
      )
    })
    .collect::<Result<Vec<_>, _>>()?;
  let mut accumulator = AllocatedPointNonInfinity::from_allocated_point(&fixed[0]);
  // With B = 2^(width-2), every accumulator starts at least at B. The table
  // scalar is at most B (equal only in the last window, after earlier additions).
  // Their sum is bounded by B + 4*(B-1)/3 < n for both orders.
  for (i, table) in domain.tables.iter().enumerate() {
    let mut cs = cs.namespace(|| format!("window {i}"));
    let (b0, b1) = (&bits[2 * i], &bits[2 * i + 1]);
    let mut select =
      |name, values: [E::Base; 4]| -> Result<AllocatedNum<E::Base>, SynthesisError> {
        let mut cs = cs.namespace(|| name);
        let selected = AllocatedNum::alloc(cs.namespace(|| "coordinate"), || {
          let index = usize::from(b0.get_value().ok_or(SynthesisError::AssignmentMissing)?)
            + 2 * usize::from(b1.get_value().ok_or(SynthesisError::AssignmentMissing)?);
          Ok(values[index])
        })?;
        let [v0, v1, v2, v3] = values;
        cs.enforce(
          || "table selection",
          |lc| lc + (v2 - v0, CS::one()) + (v3 - v2 - v1 + v0, b0.get_variable()),
          |lc| lc + b1.get_variable(),
          |lc| lc + selected.get_variable() - (v0, CS::one()) - (v1 - v0, b0.get_variable()),
        );
        Ok(selected)
      };
    let point = AllocatedPointNonInfinity {
      x: select("x", table.map(|point| point.0))?,
      y: select("y", table.map(|point| point.1))?,
    };
    accumulator = accumulator.add_incomplete(cs.namespace(|| "add"), &point)?;
  }
  let mut accumulator = accumulator
    .to_allocated_point(&zero)?
    .add(cs.namespace(|| "remove offset"), &fixed[1])?;
  for (i, power) in [(width - 2, &fixed[0]), (width - 1, &fixed[2])] {
    let sum = accumulator.add(cs.namespace(|| format!("complete {i}")), power)?;
    accumulator = AllocatedPoint::conditionally_select(
      cs.namespace(|| format!("select {i}")),
      &sum,
      &accumulator,
      &Boolean::from(bits[i].clone()),
    )?;
  }
  Ok(accumulator)
}

fn pack_and_enforce_nonzero<Scalar, CS>(
  mut cs: CS,
  bits: &[AllocatedBit],
) -> Result<AllocatedNum<Scalar>, SynthesisError>
where
  Scalar: ff::PrimeField + ff::PrimeFieldBits,
  CS: ConstraintSystem<Scalar>,
{
  let num = le_bits_to_num(cs.namespace(|| "pack"), bits)?;
  let inv = AllocatedNum::alloc(cs.namespace(|| "inv"), || {
    Ok(
      num
        .get_value()
        .map_or(Scalar::ZERO, |v| v.invert().unwrap_or(Scalar::ZERO)),
    )
  })?;
  cs.enforce(
    || "num * inv = 1",
    |lc| lc + num.get_variable(),
    |lc| lc + inv.get_variable(),
    |lc| lc + CS::one(),
  );

  Ok(num)
}

fn enforce_on_curve<F: PrimeField, CS>(
  mut cs: CS,
  b: F,
  x: &AllocatedNum<F>,
  y: &AllocatedNum<F>,
) -> Result<(), SynthesisError>
where
  CS: ConstraintSystem<F>,
{
  let x_sq = x.square(cs.namespace(|| "x_sq"))?;
  let x_cu = x_sq.mul(cs.namespace(|| "x_cu"), x)?;
  cs.enforce(
    || "y^2 = x^3 + a*x + b",
    |lc| lc + y.get_variable(),
    |lc| lc + y.get_variable(),
    |lc| lc + x_cu.get_variable() + (-F::from(3), x.get_variable()) + (b, CS::one()),
  );
  Ok(())
}

/// Enforces `r = x1 mod n` (exact since `x1 < p < 2n`), gated on `enabled`. This is the whole
/// acceptance decision; every other constraint holds for any honestly derived `R`.
fn enforce_r_eq_x_mod_n<F: PrimeField, CS>(
  mut cs: CS,
  domain: &Domain<F>,
  r: &AllocatedNum<F>,
  r_bits: &[Boolean],
  x1: &AllocatedNum<F>,
  enabled: &Boolean,
) -> Result<(), SynthesisError>
where
  CS: ConstraintSystem<F>,
{
  let subtract_order = Boolean::from(AllocatedBit::alloc(
    cs.namespace(|| "subtract order"),
    x1.get_value().map(|x| {
      let x_bytes = x.to_repr();
      let n_bytes = domain.order.to_repr();
      x_bytes
        .as_ref()
        .iter()
        .rev()
        .cmp(n_bytes.as_ref().iter().rev())
        .is_ge()
    }),
  )?);
  let subtract_enabled = Boolean::and(
    cs.namespace(|| "enabled subtraction"),
    enabled,
    &subtract_order,
  )?;
  let (low, high) = r_bits.split_at(domain.gap_bits.len());
  let r_low = lt_const(cs.namespace(|| "r < p - n"), low, &domain.gap_bits)?;
  if F::NUM_BITS == 384 {
    // The sum of at most 194 Boolean values is zero iff all of them are zero.
    cs.enforce(
      || "subtraction has no field wrap",
      |_| subtract_enabled.lc(CS::one(), F::ONE),
      |lc| {
        high
          .iter()
          .fold(lc, |lc, bit| lc + &bit.lc(CS::one(), F::ONE))
      },
      |lc| lc,
    );
  } else {
    // Keep the existing P-256 constraint shape.
    for (i, bit) in high.iter().enumerate() {
      cs.enforce(
        || format!("subtraction has no field wrap {i}"),
        |_| subtract_enabled.lc(CS::one(), F::ONE),
        |_| bit.lc(CS::one(), F::ONE),
        |lc| lc,
      );
    }
  }
  cs.enforce(
    || "subtraction has a low in-range remainder",
    |_| subtract_enabled.lc(CS::one(), F::ONE),
    |_| r_low.not().lc(CS::one(), F::ONE),
    |lc| lc,
  );
  let subtract_order_lc = subtract_order.lc(CS::one(), F::ONE);
  cs.enforce(
    || "enabled * (r - x1 + q * n) = 0",
    |_| enabled.lc(CS::one(), F::ONE),
    |lc| lc + r.get_variable() - x1.get_variable() + (domain.order, &subtract_order_lc),
    |lc| lc,
  );

  Ok(())
}

enum SignatureForm<'a> {
  Inverse,
  Standard(&'a Boolean),
}

fn verify<E: Engine, CS: ConstraintSystem<E::Base>>(
  mut cs: CS,
  domain: &Domain<E::Base>,
  key: (&AllocatedNum<E::Base>, &AllocatedNum<E::Base>),
  r_bits: &[AllocatedBit],
  s_bits: &[AllocatedBit],
  z_bits: &[AllocatedBit],
  form: SignatureForm<'_>,
) -> Result<(), SynthesisError> {
  let (q_x, q_y) = key;
  let width = E::Base::NUM_BITS as usize;
  assert_eq!(r_bits.len(), width);
  assert_eq!(s_bits.len(), width);
  assert_eq!(z_bits.len(), width);
  let zero = alloc_zero(cs.namespace(|| "zero"));
  let q = AllocatedPoint::<E> {
    x: q_x.clone(),
    y: q_y.clone(),
    is_infinity: zero,
  };
  enforce_on_curve(cs.namespace(|| "Q on curve"), domain.b, q_x, q_y)?;

  let r_bools: Vec<_> = r_bits.iter().cloned().map(Boolean::from).collect();
  let s_bools: Vec<_> = s_bits.iter().cloned().map(Boolean::from).collect();
  let r_lt_n = lt_const(cs.namespace(|| "r < n"), &r_bools, &domain.order_bits)?;
  Boolean::enforce_equal(
    cs.namespace(|| "enforce r < n"),
    &r_lt_n,
    &Boolean::constant(true),
  )?;
  let s_lt_n = lt_const(cs.namespace(|| "s < n"), &s_bools, &domain.order_bits)?;
  Boolean::enforce_equal(
    cs.namespace(|| "enforce s < n"),
    &s_lt_n,
    &Boolean::constant(true),
  )?;
  let r_num = pack_and_enforce_nonzero(cs.namespace(|| "r nonzero"), r_bits)?;
  pack_and_enforce_nonzero(cs.namespace(|| "s nonzero"), s_bits)?;

  let signature_sum = |mut cs: nova_snark::frontend::Namespace<'_, E::Base, CS::Root>| {
    let zg = generator_mul::<E, _>(cs.namespace(|| "z * G"), domain, z_bits)?;
    let rq = q.scalar_mul(cs.namespace(|| "r * Q"), r_bits)?;
    zg.add(cs.namespace(|| "z * G + r * Q"), &rq)
  };
  let always = Boolean::constant(true);
  let (nonce, enabled) = match form {
    SignatureForm::Inverse => {
      let sum = signature_sum(cs.namespace(|| "signature sum"))?;
      let nonce = sum.scalar_mul(cs.namespace(|| "s_inv * sum"), s_bits)?;
      enforce_finite(cs.namespace(|| "R != O"), &nonce);
      (nonce, &always)
    }
    SignatureForm::Standard(enabled) => {
      // R is a witness. Curve membership and sR = zG + rQ bind it even when the final comparison is gated.
      let nonce = AllocatedPoint::<E>::alloc(
        cs.namespace(|| "R witness"),
        (domain.witness)(q_x.get_value(), q_y.get_value(), r_bits, s_bits, z_bits),
      )?;
      enforce_finite(cs.namespace(|| "R != O"), &nonce);
      enforce_on_curve(cs.namespace(|| "R on curve"), domain.b, &nonce.x, &nonce.y)?;
      let lhs = nonce.scalar_mul(cs.namespace(|| "s * R"), s_bits)?;
      let rhs = signature_sum(cs.namespace(|| "signature sum"))?;
      lhs.enforce_equal(cs.namespace(|| "s * R = z * G + r * Q"), &rhs)?;
      (nonce, enabled)
    }
  };
  enforce_r_eq_x_mod_n(
    cs.namespace(|| "r = x(R) mod n"),
    domain,
    &r_num,
    &r_bools,
    &nonce.x,
    enabled,
  )
}

fn enforce_finite<E: Engine, CS: ConstraintSystem<E::Base>>(mut cs: CS, point: &AllocatedPoint<E>) {
  cs.enforce(
    || "finite",
    |lc| lc + point.is_infinity.get_variable(),
    |lc| lc + CS::one(),
    |lc| lc,
  );
}

// Keep the public functions bound to the coordinate field of the named NIST curve.
macro_rules! nist_api {
  ($fp:ty, $domain:ident, $mul:ident, $inverse:ident, $standard:ident, $gated:ident) => {
    /// Multiplies the NIST generator by a full-width little-endian bit string.
    pub fn $mul<E: Engine<Base = $fp>, CS: ConstraintSystem<$fp>>(
      cs: CS,
      bits: &[AllocatedBit],
    ) -> Result<AllocatedPoint<E>, SynthesisError> {
      generator_mul::<E, CS>(cs, $domain(), bits)
    }

    /// Verifies ECDSA given little-endian bits of r, the inverse of s, and the digest.
    pub fn $inverse<E: Engine<Base = $fp>, CS: ConstraintSystem<$fp>>(
      cs: CS,
      q_x: &AllocatedNum<$fp>,
      q_y: &AllocatedNum<$fp>,
      r: &[AllocatedBit],
      s_inv: &[AllocatedBit],
      z: &[AllocatedBit],
    ) -> Result<(), SynthesisError> {
      verify::<E, CS>(
        cs,
        $domain(),
        (q_x, q_y),
        r,
        s_inv,
        z,
        SignatureForm::Inverse,
      )
    }

    /// Verifies a standard ECDSA signature on a full-width witnessed digest.
    pub fn $standard<E: Engine<Base = $fp>, CS: ConstraintSystem<$fp>>(
      cs: CS,
      q_x: &AllocatedNum<$fp>,
      q_y: &AllocatedNum<$fp>,
      r: &[AllocatedBit],
      s: &[AllocatedBit],
      z: &[AllocatedBit],
    ) -> Result<(), SynthesisError> {
      $gated::<E, CS>(cs, q_x, q_y, r, s, z, &Boolean::constant(true))
    }

    /// Gates the final signature comparison. Key, scalar and nonce-point checks always apply.
    pub fn $gated<E: Engine<Base = $fp>, CS: ConstraintSystem<$fp>>(
      cs: CS,
      q_x: &AllocatedNum<$fp>,
      q_y: &AllocatedNum<$fp>,
      r: &[AllocatedBit],
      s: &[AllocatedBit],
      z: &[AllocatedBit],
      enabled: &Boolean,
    ) -> Result<(), SynthesisError> {
      verify::<E, CS>(
        cs,
        $domain(),
        (q_x, q_y),
        r,
        s,
        z,
        SignatureForm::Standard(enabled),
      )
    }
  };
}

nist_api!(
  Fp,
  p256_domain,
  p256_generator_mul,
  ecdsa_p256_verify,
  ecdsa_p256_verify_standard,
  ecdsa_p256_verify_standard_gated
);
nist_api!(
  Fp384,
  p384_domain,
  p384_generator_mul,
  ecdsa_p384_verify,
  ecdsa_p384_verify_standard,
  ecdsa_p384_verify_standard_gated
);

#[cfg(test)]
mod tests {
  use super::domain::{bits_to_scalar, P256_ORDER};
  use super::*;
  use ff::{Field, FromUniformBytes, PrimeField, PrimeFieldBits};
  use halo2curves::{
    group::{Curve, Group as _},
    secp256r1::{Fq, Secp256r1},
    CurveAffine,
  };
  use nova_snark::{frontend::test_cs::TestConstraintSystem, provider::Jerry256Engine};
  use rand_core::OsRng;

  type E = Jerry256Engine;

  #[test]
  fn generator_windows_match_native() {
    use num_bigint::BigUint;
    let order = BigUint::from_bytes_le(
      &P256_ORDER
        .iter()
        .flat_map(|limb| limb.to_le_bytes())
        .collect::<Vec<_>>(),
    );
    let boundary = BigUint::from(1u8) << 254usize;
    for value in [
      BigUint::from(0u8),
      BigUint::from(1u8),
      &order - 1u8,
      order.clone(),
      &order + 1u8,
      &boundary - 1u8,
      boundary.clone(),
      &boundary << 1usize,
      (&boundary << 2usize) - 1u8,
      BigUint::from_bytes_le(&[0x55; 32]),
      BigUint::from_bytes_le(&[0xaa; 32]),
    ] {
      let mut cs = TestConstraintSystem::<Fp>::new();
      let bits = alloc_bits(
        cs.namespace(|| "bits"),
        &(0..256).map(|i| value.bit(i)).collect::<Vec<_>>(),
      )
      .unwrap();
      let constraints = cs.num_constraints();
      let actual = p256_generator_mul::<E, _>(cs.namespace(|| "multiply"), &bits).unwrap();
      assert_eq!(cs.num_constraints() - constraints, 747);
      let expected = Secp256r1::generator() * bits_to_scalar::<Fq>(&bits).unwrap();
      let infinity = bool::from(expected.is_identity());
      assert_eq!(
        actual.is_infinity.get_value(),
        Some(Fp::from(u64::from(infinity)))
      );
      if !infinity {
        let affine = expected.to_affine();
        let coordinates = affine.coordinates().unwrap();
        assert_eq!(actual.x.get_value(), Some(*coordinates.x()));
        assert_eq!(actual.y.get_value(), Some(*coordinates.y()));
      }
      assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
    }
  }

  #[test]
  fn constant_comparisons_preserve_boundaries() {
    use num_bigint::BigUint;
    for (limbs, width) in [
      (P256_ORDER.to_vec(), 256usize),
      (vec![0x0c46_353d_039c_daae, 0x4319_0553_58e8_617b], 128usize),
    ] {
      let bytes: Vec<_> = limbs.iter().flat_map(|limb| limb.to_le_bytes()).collect();
      let bound = BigUint::from_bytes_le(&bytes);
      let bound_bits: Vec<_> = (0..width).map(|i| bound.bit(i as u64)).collect();
      for value in [
        BigUint::from(0u8),
        &bound - 1u8,
        bound.clone(),
        &bound + 1u8,
        (BigUint::from(1u8) << width) - 1u8,
      ] {
        let mut cs = TestConstraintSystem::<Fp>::new();
        let bits: Vec<_> = (0..width)
          .map(|i| {
            AllocatedBit::alloc(
              cs.namespace(|| format!("bit {i}")),
              Some(value.bit(i as u64)),
            )
            .map(Boolean::from)
            .unwrap()
          })
          .collect();
        let result = lt_const(cs.namespace(|| "compare"), &bits, &bound_bits).unwrap();
        assert_eq!(result.get_value(), Some(value < bound));
        assert!(cs.is_satisfied());
        Boolean::enforce_equal(
          cs.namespace(|| "wrong answer"),
          &result,
          &Boolean::constant(value >= bound),
        )
        .unwrap();
        assert!(cs.which_is_unsatisfied().is_some());
      }
    }
  }

  /// Interprets a point's x-coordinate as a scalar mod n.
  fn fp_to_fq(x: &Fp) -> Fq {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(x.to_repr().as_ref());
    Fq::from_uniform_bytes(&wide)
  }

  /// Reduces a big-endian byte string mod n; on a SHA-256 digest this is ECDSA's
  /// digest-to-scalar conversion (FIPS 186-4 6.4).
  fn be_bytes_to_fq(bytes: &[u8; 32]) -> Fq {
    let mut wide = [0u8; 64];
    for (i, byte) in bytes.iter().rev().enumerate() {
      wide[i] = *byte;
    }
    Fq::from_uniform_bytes(&wide)
  }

  /// Reduces a big-endian byte string mod p.
  fn be_bytes_to_fp(bytes: &[u8]) -> Fp {
    let mut wide = [0u8; 64];
    for (i, byte) in bytes.iter().rev().enumerate() {
      wide[i] = *byte;
    }
    Fp::from_uniform_bytes(&wide)
  }

  fn fq_to_be_bytes(v: &Fq) -> [u8; 32] {
    let mut bytes: [u8; 32] = v.to_repr().as_ref().try_into().unwrap();
    bytes.reverse();
    bytes
  }

  fn fp_to_be_bytes(v: &Fp) -> [u8; 32] {
    let mut bytes: [u8; 32] = v.to_repr().as_ref().try_into().unwrap();
    bytes.reverse();
    bytes
  }

  fn fq_bits_le(v: &Fq) -> Vec<bool> {
    v.to_le_bits().iter().map(|b| *b).collect()
  }

  /// The le bits of a big-endian byte string, as an unreduced 256-bit integer.
  fn be_bytes_bits_le(bytes: &[u8; 32]) -> Vec<bool> {
    bytes
      .iter()
      .rev()
      .flat_map(|byte| (0..8).map(move |i| (byte >> i) & 1 == 1))
      .collect()
  }

  /// A fresh key pair and a signature (r, s) on the digest z.
  fn sign(z: &Fq) -> (Secp256r1, Fq, Fq) {
    let d = Fq::random(OsRng);
    let q = Secp256r1::generator() * d;
    let (r, s) = loop {
      let k = Fq::random(OsRng);
      let r_pt = (Secp256r1::generator() * k).to_affine();
      let r = fp_to_fq(r_pt.coordinates().unwrap().x());
      let s = k.invert().unwrap() * (z + r * d);
      if !bool::from(r.is_zero()) && !bool::from(s.is_zero()) {
        break (r, s);
      }
    };
    (q, r, s)
  }

  fn alloc_bits<CS: ConstraintSystem<Fp>>(
    mut cs: CS,
    bits: &[bool],
  ) -> Result<Vec<AllocatedBit>, SynthesisError> {
    bits
      .iter()
      .enumerate()
      .map(|(i, bit)| AllocatedBit::alloc(cs.namespace(|| format!("bit {i}")), Some(*bit)))
      .collect()
  }

  fn run_verify<CS: ConstraintSystem<Fp>>(
    cs: &mut CS,
    q: &Secp256r1,
    r_bits: &[bool],
    s_bits: &[bool],
    z_bits: &[bool],
  ) -> Result<(), SynthesisError> {
    let q_coords = q.to_affine();
    let q_coords = q_coords.coordinates().unwrap();
    let q_x = AllocatedNum::alloc(cs.namespace(|| "q_x"), || Ok(*q_coords.x()))?;
    let q_y = AllocatedNum::alloc(cs.namespace(|| "q_y"), || Ok(*q_coords.y()))?;
    let r_bits = alloc_bits(cs.namespace(|| "r bits"), r_bits)?;
    let s_bits = alloc_bits(cs.namespace(|| "s bits"), s_bits)?;
    let z_bits = alloc_bits(cs.namespace(|| "z bits"), z_bits)?;
    ecdsa_p256_verify_standard::<E, _>(
      cs.namespace(|| "verify"),
      &q_x,
      &q_y,
      &r_bits,
      &s_bits,
      &z_bits,
    )
  }

  fn synthesize_verify<CS: ConstraintSystem<Fp>>(
    cs: &mut CS,
    q: &Secp256r1,
    r: &Fq,
    s: &Fq,
    z_bits: &[bool],
  ) -> Result<(), SynthesisError> {
    run_verify(cs, q, &fq_bits_le(r), &fq_bits_le(s), z_bits)
  }

  fn synthesize_verify_inverse<CS: ConstraintSystem<Fp>>(
    cs: &mut CS,
    q: &Secp256r1,
    r: &Fq,
    s_inv: &Fq,
    z: &Fq,
  ) -> Result<(), SynthesisError> {
    let q_coords = q.to_affine();
    let q_coords = q_coords.coordinates().unwrap();
    let q_x = AllocatedNum::alloc(cs.namespace(|| "q_x"), || Ok(*q_coords.x()))?;
    let q_y = AllocatedNum::alloc(cs.namespace(|| "q_y"), || Ok(*q_coords.y()))?;
    let r_bits = alloc_bits(cs.namespace(|| "r bits"), &fq_bits_le(r))?;
    let s_inv_bits = alloc_bits(cs.namespace(|| "s_inv bits"), &fq_bits_le(s_inv))?;
    let z_bits = alloc_bits(cs.namespace(|| "z bits"), &fq_bits_le(z))?;
    ecdsa_p256_verify::<E, _>(
      cs.namespace(|| "verify inverse"),
      &q_x,
      &q_y,
      &r_bits,
      &s_inv_bits,
      &z_bits,
    )
  }

  #[test]
  fn test_p256_order_limbs() {
    let n_hex: String = P256_ORDER
      .iter()
      .rev()
      .map(|limb| format!("{limb:016x}"))
      .collect();
    assert_eq!(format!("0x{n_hex}"), <Fq as PrimeField>::MODULUS);
  }

  /// The `x(R) >= n` branch covers a 2^-129 fraction of x-coordinates, so random signing never
  /// reaches it; drive the reduction directly instead.
  #[test]
  fn test_mod_n_reduction_is_exact() {
    let n = Fp::from_raw(P256_ORDER);
    // p - n, about 2^127, so p < 2n
    let p_minus_n = -n;

    /// Whether `(r, x1)` satisfies the reduction, with the gadget's `0 < r < n` checks.
    fn accepts_if(r: Fp, x1: Fp, enabled: bool) -> bool {
      let mut cs = TestConstraintSystem::<Fp>::new();
      let r_le: Vec<bool> = r.to_le_bits().iter().map(|b| *b).collect();
      let r_bits = alloc_bits(cs.namespace(|| "r bits"), &r_le).unwrap();
      let r_bools: Vec<Boolean> = r_bits.iter().map(|b| Boolean::from(b.clone())).collect();
      let lt = lt_const(
        cs.namespace(|| "r < n"),
        &r_bools,
        &p256_domain().order_bits,
      )
      .unwrap();
      Boolean::enforce_equal(
        cs.namespace(|| "enforce r < n"),
        &lt,
        &Boolean::constant(true),
      )
      .unwrap();
      let r_num = pack_and_enforce_nonzero(cs.namespace(|| "r nonzero"), &r_bits).unwrap();
      let x1 = AllocatedNum::alloc(cs.namespace(|| "x1"), || Ok(x1)).unwrap();
      enforce_r_eq_x_mod_n(
        cs.namespace(|| "reduce"),
        p256_domain(),
        &r_num,
        &r_bools,
        &x1,
        &Boolean::constant(enabled),
      )
      .unwrap();
      cs.is_satisfied()
    }

    let accepts = |r, x1| accepts_if(r, x1, true);

    // x1 < n: the identity
    assert!(accepts(Fp::from(12345), Fp::from(12345)));
    assert!(!accepts(Fp::from(12345), Fp::from(12346)));

    // n <= x1 < p: exactly one n is subtracted (x1 = n is skipped, it would mean r = 0)
    for k in [Fp::ONE, Fp::from(2), p_minus_n - Fp::ONE] {
      assert!(
        accepts(k, n + k),
        "a valid signature with x(R) >= n must verify"
      );
      assert!(!accepts(k + Fp::ONE, n + k));
    }

    assert!(accepts_if(n - Fp::ONE, n + Fp::ONE, false));

    // for any invalid (r, x1), Fig. 6's witness q = (r - x1) * n^-1 mod p passes its own
    // range check, so that formulation accepts where this one must reject
    let n_be = fp_to_be_bytes(&n);
    let r = Fp::from(0xdead_beef);
    for _ in 0..16 {
      let x1 = Fp::random(OsRng);
      let q = (r - x1) * n.invert().unwrap();
      assert!(
        fp_to_be_bytes(&q) < n_be,
        "Fig. 6's range check on q is vacuous"
      );
      assert!(!accepts(r, x1), "the reduction used here must reject it");
    }
  }

  #[test]
  fn test_ecdsa_p256_verify() {
    let z = Fq::random(OsRng);
    let (q, r, s) = sign(&z);

    let mut cs = TestConstraintSystem::<Fp>::new();
    synthesize_verify(&mut cs, &q, &r, &s, &fq_bits_le(&z)).unwrap();
    assert!(cs.is_satisfied());

    let neg_s = -s;
    let high_s = if fq_to_be_bytes(&s) > fq_to_be_bytes(&neg_s) {
      s
    } else {
      neg_s
    };
    let mut cs = TestConstraintSystem::<Fp>::new();
    synthesize_verify(&mut cs, &q, &r, &high_s, &fq_bits_le(&z)).unwrap();
    assert!(cs.is_satisfied(), "high-s signatures must be accepted");

    // the standard (u1, u2) formulation accepts the same signature
    {
      let s_inv = s.invert().unwrap();
      let u1 = z * s_inv;
      let u2 = r * s_inv;
      let r_pt = (Secp256r1::generator() * u1 + q * u2).to_affine();
      assert_eq!(fp_to_fq(r_pt.coordinates().unwrap().x()), r);
    }

    // the inverse-input API form verifies it too
    let mut cs = TestConstraintSystem::<Fp>::new();
    synthesize_verify_inverse(&mut cs, &q, &r, &s.invert().unwrap(), &z).unwrap();
    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());

    for (name, q_bad, r_bad, s_bad, z_bad) in [
      ("tampered r", q, r + Fq::ONE, s, z),
      ("tampered s", q, r, s + Fq::ONE, z),
      ("tampered z", q, r, s, z + Fq::ONE),
      (
        "wrong key",
        Secp256r1::generator() * Fq::random(OsRng),
        r,
        s,
        z,
      ),
    ] {
      let mut cs = TestConstraintSystem::<Fp>::new();
      synthesize_verify(&mut cs, &q_bad, &r_bad, &s_bad, &fq_bits_le(&z_bad)).unwrap();
      assert!(!cs.is_satisfied(), "{name} must not satisfy the circuit");
    }

    // scalars outside (0, n) are rejected regardless of the rest of the witness
    let zero_bits = vec![false; 256];
    let n_bits = p256_domain().order_bits.clone();
    let (valid_r, valid_s) = (fq_bits_le(&r), fq_bits_le(&s));
    for (name, r_bits, s_bits) in [
      ("r = 0", zero_bits.clone(), valid_s.clone()),
      ("s = 0", valid_r.clone(), zero_bits),
      ("r = n", n_bits.clone(), valid_s),
      ("s = n", valid_r, n_bits),
    ] {
      let mut cs = TestConstraintSystem::<Fp>::new();
      run_verify(&mut cs, &q, &r_bits, &s_bits, &fq_bits_le(&z)).unwrap();
      assert!(!cs.is_satisfied(), "{name} must not satisfy the circuit");
    }

    // an off-curve key, with an otherwise consistent signature
    let mut cs = TestConstraintSystem::<Fp>::new();
    let q_x = AllocatedNum::alloc(cs.namespace(|| "q_x"), || Ok(Fp::from(42u64))).unwrap();
    let q_y = AllocatedNum::alloc(cs.namespace(|| "q_y"), || Ok(Fp::from(42u64))).unwrap();
    let r_bits = alloc_bits(cs.namespace(|| "r bits"), &fq_bits_le(&r)).unwrap();
    let s_bits = alloc_bits(cs.namespace(|| "s bits"), &fq_bits_le(&s)).unwrap();
    let z_bits = alloc_bits(cs.namespace(|| "z bits"), &fq_bits_le(&z)).unwrap();
    ecdsa_p256_verify_standard::<E, _>(
      cs.namespace(|| "verify"),
      &q_x,
      &q_y,
      &r_bits,
      &s_bits,
      &z_bits,
    )
    .unwrap();
    assert!(
      !cs.is_satisfied(),
      "off-curve key must not satisfy the circuit"
    );
  }

  /// Cross-verifies both directions against RustCrypto `p256`, pinning the encoding conventions
  /// (digest-to-scalar, big-endian `(r, s)` and SEC1 key, `r = x(R) mod n`) to a third party.
  #[test]
  fn test_ecdsa_p256_cross_verify_with_rustcrypto() {
    use p256::ecdsa::{
      signature::hazmat::{PrehashSigner, PrehashVerifier},
      Signature, SigningKey, VerifyingKey,
    };
    use sha2::{Digest, Sha256};

    let digest: [u8; 32] = Sha256::digest(b"Nova-T256 ECDSA gadget cross-verification").into();

    // (1) our signatures are accepted by `p256`
    for _ in 0..4 {
      let z = be_bytes_to_fq(&digest);
      let (q, r, s) = sign(&z);

      let q_affine = q.to_affine();
      let q_coords = q_affine.coordinates().unwrap();
      let mut sec1 = [0u8; 65];
      sec1[0] = 0x04;
      sec1[1..33].copy_from_slice(&fp_to_be_bytes(q_coords.x()));
      sec1[33..].copy_from_slice(&fp_to_be_bytes(q_coords.y()));
      let vk = VerifyingKey::from_sec1_bytes(&sec1).unwrap();

      // both s and n - s are valid ECDSA signatures; low-s normalization must not matter
      let neg_s = -s;
      let (low_s, high_s) = if fq_to_be_bytes(&s) < fq_to_be_bytes(&neg_s) {
        (s, neg_s)
      } else {
        (neg_s, s)
      };
      assert!(fq_to_be_bytes(&high_s) > fq_to_be_bytes(&low_s));
      for s in [low_s, high_s] {
        let sig = Signature::from_scalars(fq_to_be_bytes(&r), fq_to_be_bytes(&s)).unwrap();
        vk.verify_prehash(&digest, &sig)
          .expect("p256 must accept a signature produced here");

        let mut cs = TestConstraintSystem::<Fp>::new();
        synthesize_verify(&mut cs, &q, &r, &s, &be_bytes_bits_le(&digest)).unwrap();
        assert!(cs.is_satisfied());
      }

      for (name, bad_r, bad_s) in [
        ("tampered r", r + Fq::ONE, s),
        ("tampered s", r, s + Fq::ONE),
      ] {
        let bad_sig =
          Signature::from_scalars(fq_to_be_bytes(&bad_r), fq_to_be_bytes(&bad_s)).unwrap();
        assert!(
          vk.verify_prehash(&digest, &bad_sig).is_err(),
          "p256 must reject {name}"
        );
        let mut cs = TestConstraintSystem::<Fp>::new();
        synthesize_verify(&mut cs, &q, &bad_r, &bad_s, &be_bytes_bits_le(&digest)).unwrap();
        assert!(!cs.is_satisfied(), "the circuit must reject {name}");
      }
    }

    // (2) `p256` signatures satisfy our circuit
    for _ in 0..4 {
      let d = Fq::random(OsRng);
      let sk = SigningKey::from_bytes(&fq_to_be_bytes(&d).into()).unwrap();
      let sig: Signature = sk.sign_prehash(&digest).unwrap();
      let (r_be, s_be) = sig.split_bytes();

      // the public keys agree, so our scalar multiplication matches theirs
      let q = Secp256r1::generator() * d;
      let their_q = sk.verifying_key().to_encoded_point(false);
      let q_affine = q.to_affine();
      let q_coords = q_affine.coordinates().unwrap();
      assert_eq!(be_bytes_to_fp(their_q.x().unwrap()), *q_coords.x());
      assert_eq!(be_bytes_to_fp(their_q.y().unwrap()), *q_coords.y());

      let r = be_bytes_to_fq(&r_be.into());
      let s = be_bytes_to_fq(&s_be.into());

      // the digest is fed as raw big-endian bits, unreduced
      let mut cs = TestConstraintSystem::<Fp>::new();
      synthesize_verify(&mut cs, &q, &r, &s, &be_bytes_bits_le(&digest)).unwrap();
      assert!(
        cs.is_satisfied(),
        "a signature produced by p256 must satisfy the circuit"
      );

      // the same signature, under a different digest
      let other: [u8; 32] = Sha256::digest(b"a different message").into();
      assert!(sk.verifying_key().verify_prehash(&other, &sig).is_err());
      let mut cs = TestConstraintSystem::<Fp>::new();
      synthesize_verify(&mut cs, &q, &r, &s, &be_bytes_bits_le(&other)).unwrap();
      assert!(!cs.is_satisfied());
    }
  }
}

#[cfg(test)]
mod p384_tests;
