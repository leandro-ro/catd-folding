//! Benchmark-only non-native NIST ECDSA baseline with incomplete affine addition.
use ff::{PrimeField, PrimeFieldBits};
use halo2curves::{
  group::Curve,
  secp256r1::{Fp, Fq, Secp256r1},
  CurveAffine,
};
use nova_snark::{
  frontend::{AllocatedBit, Boolean, ConstraintSystem, LinearCombination, SynthesisError},
  gadgets::{
    nonnative::{
      bignat::{nat_to_limbs, BigNat, BigNatParams},
      util::Num,
    },
    utils::{alloc_bignat_constant, conditionally_select_bignat},
  },
};
use num_bigint::{BigInt, Sign};

use crate::gadgets::ecdsa::lt_const;

/// Bits per `BigNat` limb. Products of two limbs must fit in the host field with room for the
/// carry bound, which caps this at ~125 bits; 64 is what `nova-snark` itself uses.
const LIMB_WIDTH: usize = 64;

/// Width of the modulus multiple witnessed by [`assert_congruent`]: its sides differ by fewer
/// than twelve moduli, so five bits are ample.
const K_BITS: usize = 5;

/// The NIST curve parameters as integers, together with the powers `2^i * G` used to multiply
/// the fixed base without in-circuit doublings.
#[derive(Clone, Debug)]
pub struct NistDomain {
  /// The base field modulus `p`.
  pub p: BigInt,
  /// The group order `n`.
  pub n: BigInt,
  /// The curve constant `b` in `y^2 = x^3 - 3x + b`.
  pub b: BigInt,
  /// `2^i * G` for each scalar bit, as affine coordinate pairs.
  pub g_powers: Vec<(BigInt, BigInt)>,
}

fn to_int<F: PrimeField>(v: &F) -> BigInt {
  BigInt::from_bytes_le(Sign::Plus, v.to_repr().as_ref())
}

fn modulus_of<F: PrimeField>() -> BigInt {
  let hex = F::MODULUS.trim_start_matches("0x");
  BigInt::parse_bytes(hex.as_bytes(), 16).expect("modulus is hex")
}

/// Original name for the P-256 benchmark domain.
pub type P256Domain = NistDomain;

impl NistDomain {
  /// Builds the original P-256 benchmark domain.
  pub fn new() -> Self {
    Self::from_generator(
      modulus_of::<Fp>(),
      modulus_of::<Fq>(),
      Secp256r1::generator(),
      |p| {
        let affine = p.to_affine();
        let xy = affine.coordinates().unwrap();
        (to_int(xy.x()), to_int(xy.y()))
      },
    )
  }

  /// Builds the P-384 benchmark domain with one generator power per scalar bit.
  pub fn p384() -> Self {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    Self::from_generator(
      modulus_of::<halo2curves::jerry384::Fp>(),
      modulus_of::<p384::Scalar>(),
      p384::ProjectivePoint::GENERATOR,
      |p| {
        let encoded = p.to_affine().to_encoded_point(false);
        (
          BigInt::from_bytes_be(Sign::Plus, encoded.x().unwrap()),
          BigInt::from_bytes_be(Sign::Plus, encoded.y().unwrap()),
        )
      },
    )
  }

  fn from_generator<G: halo2curves::group::Group>(
    p: BigInt,
    n: BigInt,
    mut g: G,
    coordinates: impl Fn(G) -> (BigInt, BigInt),
  ) -> Self {
    let g_powers: Vec<_> = (0..n.bits())
      .map(|_| {
        let xy = coordinates(g);
        g = g.double();
        xy
      })
      .collect();
    let (x, y) = &g_powers[0];
    let b = rem(y * y - x * x * x + x * 3, &p);
    Self { p, n, b, g_powers }
  }
}

impl Default for NistDomain {
  fn default() -> Self {
    Self::new()
  }
}

/// One ECDSA instance as integers, so that the same witness drives the circuit over any host
/// field. Mirrors the inputs of [`crate::gadgets::ecdsa::ecdsa_p256_verify`].
#[derive(Clone, Debug)]
pub struct EcdsaInstance {
  /// Public key x-coordinate.
  pub q_x: BigInt,
  /// Public key y-coordinate.
  pub q_y: BigInt,
  /// Signature component `r`.
  pub r: BigInt,
  /// Signature component `s^{-1} mod n`.
  pub s_inv: BigInt,
  /// The message digest, as the unreduced digest integer ECDSA feeds to the scalar arithmetic.
  pub z: BigInt,
}

/// A modulus as both a circuit constant and an integer, with `min_bits` set so that `mult_mod`
/// sizes its quotient correctly.
struct Modulus<F: PrimeField> {
  bn: BigNat<F>,
  int: BigInt,
  limbs: Vec<F>,
}

impl<F: PrimeField> Modulus<F> {
  fn alloc<CS: ConstraintSystem<F>>(mut cs: CS, int: &BigInt) -> Result<Self, SynthesisError> {
    let n_limbs = (int.bits() as usize).div_ceil(LIMB_WIDTH);
    let mut bn = alloc_bignat_constant(cs.namespace(|| "const"), int, LIMB_WIDTH, n_limbs)?;
    // `alloc_bignat_constant` leaves this at zero, costing two limbs per quotient
    bn.params.min_bits = int.bits() as usize - 1;
    Ok(Self {
      bn,
      int: int.clone(),
      limbs: nat_to_limbs(int, LIMB_WIDTH, n_limbs)?,
    })
  }
}

/// An affine point with emulated coordinates.
#[derive(Clone)]
struct Point<F: PrimeField> {
  x: BigNat<F>,
  y: BigNat<F>,
}

/// A witnessed emulated field element, with its limbs range-checked.
fn alloc_fp<F: PrimeField, CS: ConstraintSystem<F>>(
  m: &Modulus<F>,
  mut cs: CS,
  value: Option<BigInt>,
) -> Result<BigNat<F>, SynthesisError> {
  let bn = BigNat::alloc_from_nat(
    cs.namespace(|| "alloc"),
    || value.clone().ok_or(SynthesisError::AssignmentMissing),
    LIMB_WIDTH,
    m.bn.params.n_limbs,
  )?;
  bn.assert_well_formed(cs.namespace(|| "well formed"))?;
  Ok(bn)
}

fn const_fp<F: PrimeField, CS: ConstraintSystem<F>>(
  m: &Modulus<F>,
  mut cs: CS,
  value: &BigInt,
) -> Result<BigNat<F>, SynthesisError> {
  alloc_bignat_constant(
    cs.namespace(|| "const"),
    value,
    LIMB_WIDTH,
    m.bn.params.n_limbs,
  )
}

/// `a * b mod m`. The remainder is not forced canonical; every use sits inside a congruence
/// that holds for any representative.
fn mul_mod<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  a: &BigNat<F>,
  b: &BigNat<F>,
  m: &Modulus<F>,
) -> Result<BigNat<F>, SynthesisError> {
  Ok(a.mult_mod(cs.namespace(|| "mult_mod"), b, &m.bn)?.1)
}

/// Multiplies every limb of `a` by the small constant `k`, without constraints.
fn scale<F: PrimeField>(a: &BigNat<F>, k: u64) -> BigNat<F> {
  let kf = F::from(k);
  BigNat {
    limbs: a
      .limbs
      .iter()
      .map(|l| LinearCombination::zero() + (kf, l))
      .collect(),
    limb_values: a
      .limb_values
      .as_ref()
      .map(|vs| vs.iter().map(|v| *v * kf).collect()),
    value: a.value.as_ref().map(|v| v * BigInt::from(k)),
    params: BigNatParams {
      max_word: &a.params.max_word * k,
      ..a.params.clone()
    },
  }
}

fn weighted_sum<F: PrimeField>(terms: &[(u64, &BigNat<F>)]) -> Result<BigNat<F>, SynthesisError> {
  let mut iter = terms.iter().map(|(k, t)| scale(t, *k));
  let first = iter.next().expect("at least one term");
  iter.try_fold(first, |acc, t| acc.add(&t))
}

/// `k * m` as limb-wise linear forms, for a `k` already range-checked to [`K_BITS`] bits.
fn modulus_multiple<F: PrimeField>(k: &Num<F>, m: &Modulus<F>) -> BigNat<F> {
  let k_max = (1u64 << K_BITS) - 1;
  BigNat {
    limbs: m
      .limbs
      .iter()
      .map(|mi| LinearCombination::zero() + (*mi, &k.num))
      .collect(),
    limb_values: k
      .value
      .map(|kv| m.limbs.iter().map(|mi| *mi * kv).collect()),
    value: None, // unused: `equal_when_carried` reads limb values only
    params: BigNatParams {
      min_bits: 0,
      max_word: &m.bn.params.max_word * k_max,
      limb_width: LIMB_WIDTH,
      n_limbs: m.bn.params.n_limbs,
    },
  }
}

/// Enforces `sum(lhs) === sum(rhs) (mod m)` by witnessing the modulus multiples that make the
/// sums equal as integers. ~20 constraints, against ~800 for a `mult_mod`.
fn assert_congruent<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  lhs: &[(u64, &BigNat<F>)],
  rhs: &[(u64, &BigNat<F>)],
  m: &Modulus<F>,
) -> Result<(), SynthesisError> {
  let left = weighted_sum(lhs)?;
  let right = weighted_sum(rhs)?;

  // one multiple is always zero; both are allocated so the shape is witness-independent
  let delta = left.value.as_ref().zip(right.value.as_ref()).map(|(l, r)| {
    let d = (l - r) / &m.int;
    i64::try_from(d).expect("congruence sides differ by a handful of moduli")
  });
  let k_left = Num::alloc(cs.namespace(|| "k_left"), || {
    let d = delta.ok_or(SynthesisError::AssignmentMissing)?;
    Ok(F::from(d.unsigned_abs() * u64::from(d < 0)))
  })?;
  let k_right = Num::alloc(cs.namespace(|| "k_right"), || {
    let d = delta.ok_or(SynthesisError::AssignmentMissing)?;
    Ok(F::from(d.unsigned_abs() * u64::from(d > 0)))
  })?;
  k_left.fits_in_bits(cs.namespace(|| "k_left range"), K_BITS)?;
  k_right.fits_in_bits(cs.namespace(|| "k_right range"), K_BITS)?;

  let left = left.add(&modulus_multiple(&k_left, m))?;
  let right = right.add(&modulus_multiple(&k_right, m))?;
  left.equal_when_carried_regroup(cs.namespace(|| "carry"), &right)
}

fn rem(v: BigInt, m: &BigInt) -> BigInt {
  let r = v % m;
  if r.sign() == Sign::Minus {
    r + m
  } else {
    r
  }
}

fn inv_mod(v: &BigInt, m: &BigInt) -> BigInt {
  v.modpow(&(m - BigInt::from(2u8)), m)
}

/// Incomplete affine addition, for `x(p1) != x(p2)`. The chord equations are rearranged so both
/// sides stay non-negative. Four `mult_mod`s and three congruences.
fn add_incomplete<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  p1: &Point<F>,
  p2: &Point<F>,
  m: &Modulus<F>,
) -> Result<Point<F>, SynthesisError> {
  let witness = (|| {
    let (x1, y1) = (p1.x.value.as_ref()?, p1.y.value.as_ref()?);
    let (x2, y2) = (p2.x.value.as_ref()?, p2.y.value.as_ref()?);
    let lambda = rem(
      rem(y2 - y1, &m.int) * inv_mod(&rem(x2 - x1, &m.int), &m.int),
      &m.int,
    );
    let x3 = rem(&lambda * &lambda - x1 - x2, &m.int);
    let y3 = rem(&lambda * (x1 - &x3) - y1, &m.int);
    Some((lambda, x3, y3))
  })();

  let lambda = alloc_fp(
    m,
    cs.namespace(|| "lambda"),
    witness.as_ref().map(|w| w.0.clone()),
  )?;
  let x3 = alloc_fp(
    m,
    cs.namespace(|| "x3"),
    witness.as_ref().map(|w| w.1.clone()),
  )?;
  let y3 = alloc_fp(
    m,
    cs.namespace(|| "y3"),
    witness.as_ref().map(|w| w.2.clone()),
  )?;

  // lambda*x2 + y1 === lambda*x1 + y2
  let lx2 = mul_mod(cs.namespace(|| "lambda*x2"), &lambda, &p2.x, m)?;
  let lx1 = mul_mod(cs.namespace(|| "lambda*x1"), &lambda, &p1.x, m)?;
  assert_congruent(
    cs.namespace(|| "slope"),
    &[(1, &lx2), (1, &p1.y)],
    &[(1, &lx1), (1, &p2.y)],
    m,
  )?;

  // lambda^2 === x3 + x1 + x2
  let ll = mul_mod(cs.namespace(|| "lambda^2"), &lambda, &lambda, m)?;
  assert_congruent(
    cs.namespace(|| "x3 eq"),
    &[(1, &ll)],
    &[(1, &x3), (1, &p1.x), (1, &p2.x)],
    m,
  )?;

  // lambda*x1 === y3 + y1 + lambda*x3
  let lx3 = mul_mod(cs.namespace(|| "lambda*x3"), &lambda, &x3, m)?;
  assert_congruent(
    cs.namespace(|| "y3 eq"),
    &[(1, &lx1)],
    &[(1, &y3), (1, &p1.y), (1, &lx3)],
    m,
  )?;

  Ok(Point { x: x3, y: y3 })
}

/// Incomplete affine doubling for `a = -3`: `lambda = 3(x^2 - 1)/(2y)`, valid since `y != 0`
/// on every point of either odd-order NIST group. Five `mult_mod`s.
fn double_incomplete<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  p: &Point<F>,
  m: &Modulus<F>,
) -> Result<Point<F>, SynthesisError> {
  let witness = (|| {
    let (x, y) = (p.x.value.as_ref()?, p.y.value.as_ref()?);
    let numerator = rem(BigInt::from(3u8) * (x * x - BigInt::from(1u8)), &m.int);
    let denominator = rem(BigInt::from(2u8) * y, &m.int);
    let lambda = rem(numerator * inv_mod(&denominator, &m.int), &m.int);
    let x3 = rem(&lambda * &lambda - BigInt::from(2u8) * x, &m.int);
    let y3 = rem(&lambda * (x - &x3) - y, &m.int);
    Some((lambda, x3, y3))
  })();

  let lambda = alloc_fp(
    m,
    cs.namespace(|| "lambda"),
    witness.as_ref().map(|w| w.0.clone()),
  )?;
  let x3 = alloc_fp(
    m,
    cs.namespace(|| "x3"),
    witness.as_ref().map(|w| w.1.clone()),
  )?;
  let y3 = alloc_fp(
    m,
    cs.namespace(|| "y3"),
    witness.as_ref().map(|w| w.2.clone()),
  )?;
  let one = const_fp(m, cs.namespace(|| "one"), &BigInt::from(1u8))?;

  // 2*lambda*y + 3 === 3*x^2   (i.e. lambda*2y = 3x^2 - 3)
  let xx = mul_mod(cs.namespace(|| "x^2"), &p.x, &p.x, m)?;
  let ly = mul_mod(cs.namespace(|| "lambda*y"), &lambda, &p.y, m)?;
  assert_congruent(
    cs.namespace(|| "slope"),
    &[(2, &ly), (3, &one)],
    &[(3, &xx)],
    m,
  )?;

  // lambda^2 === x3 + 2*x
  let ll = mul_mod(cs.namespace(|| "lambda^2"), &lambda, &lambda, m)?;
  assert_congruent(
    cs.namespace(|| "x3 eq"),
    &[(1, &ll)],
    &[(1, &x3), (2, &p.x)],
    m,
  )?;

  // lambda*x === y3 + y + lambda*x3
  let lx = mul_mod(cs.namespace(|| "lambda*x"), &lambda, &p.x, m)?;
  let lx3 = mul_mod(cs.namespace(|| "lambda*x3"), &lambda, &x3, m)?;
  assert_congruent(
    cs.namespace(|| "y3 eq"),
    &[(1, &lx)],
    &[(1, &y3), (1, &p.y), (1, &lx3)],
    m,
  )?;

  Ok(Point { x: x3, y: y3 })
}

fn select_point<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  a: &Point<F>,
  b: &Point<F>,
  cond: &Boolean,
) -> Result<Point<F>, SynthesisError> {
  Ok(Point {
    x: conditionally_select_bignat(cs.namespace(|| "x"), &a.x, &b.x, cond)?,
    y: conditionally_select_bignat(cs.namespace(|| "y"), &a.y, &b.y, cond)?,
  })
}

/// Double-and-add over `power(cs, i) = 2^i * P`, assuming `bits[0] = 1` and subtracting the
/// assumed term back out when it is not.
fn double_and_add<F, CS, P>(
  mut cs: CS,
  bits: &[AllocatedBit],
  mut power: P,
  neg_base: &Point<F>,
  m: &Modulus<F>,
) -> Result<Point<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
  P: FnMut(&mut CS, usize) -> Result<Point<F>, SynthesisError>,
{
  let mut acc = power(&mut cs, 0)?;
  for (i, bit) in bits.iter().enumerate().skip(1) {
    let p = power(&mut cs, i)?;
    let sum = add_incomplete(cs.namespace(|| format!("add {i}")), &acc, &p, m)?;
    acc = select_point(
      cs.namespace(|| format!("select {i}")),
      &sum,
      &acc,
      &Boolean::from(bit.clone()),
    )?;
  }

  let without = add_incomplete(cs.namespace(|| "remove slack"), &acc, neg_base, m)?;
  select_point(
    cs.namespace(|| "slack select"),
    &acc,
    &without,
    &Boolean::from(bits[0].clone()),
  )
}

/// `k * G` for the fixed generator: the powers are constants, so no doublings are synthesized.
fn fixed_base_mul<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  bits: &[AllocatedBit],
  domain: &NistDomain,
  m: &Modulus<F>,
) -> Result<Point<F>, SynthesisError> {
  let (gx, gy) = &domain.g_powers[0];
  let neg_base = Point {
    x: const_fp(m, cs.namespace(|| "-G x"), gx)?,
    y: const_fp(m, cs.namespace(|| "-G y"), &(&domain.p - gy))?,
  };
  double_and_add(
    cs,
    bits,
    |cs, i| {
      let (x, y) = &domain.g_powers[i];
      Ok(Point {
        x: const_fp(m, cs.namespace(|| format!("power {i} x")), x)?,
        y: const_fp(m, cs.namespace(|| format!("power {i} y")), y)?,
      })
    },
    &neg_base,
    m,
  )
}

/// `k * Q` for a witnessed base: the powers come from an in-circuit doubling chain.
fn variable_base_mul<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  bits: &[AllocatedBit],
  base: &Point<F>,
  m: &Modulus<F>,
) -> Result<Point<F>, SynthesisError> {
  let neg_y = alloc_fp(
    m,
    cs.namespace(|| "-Q y"),
    base.y.value.as_ref().map(|y| rem(&m.int - y, &m.int)),
  )?;
  assert_congruent(
    cs.namespace(|| "-Q y is the negation"),
    &[(1, &base.y), (1, &neg_y)],
    &[(1, &m.bn)],
    m,
  )?;
  let neg_base = Point {
    x: base.x.clone(),
    y: neg_y,
  };

  let mut running = base.clone();
  double_and_add(
    cs,
    bits,
    |cs, i| {
      if i > 0 {
        running = double_incomplete(cs.namespace(|| format!("double {i}")), &running, m)?;
      }
      Ok(running.clone())
    },
    &neg_base,
    m,
  )
}

/// A scalar-width value as booleanity-checked bits plus the `BigNat` they pack into. The limbs are
/// linear forms over the bits, so booleanity *is* the range check.
fn alloc_bits_and_bignat<F: PrimeField, CS: ConstraintSystem<F>>(
  modulus: &Modulus<F>,
  mut cs: CS,
  value: Option<&BigInt>,
) -> Result<(Vec<AllocatedBit>, BigNat<F>), SynthesisError> {
  let n_limbs = modulus.bn.params.n_limbs;
  let bits = (0..n_limbs * LIMB_WIDTH)
    .map(|i| {
      AllocatedBit::alloc(
        cs.namespace(|| format!("bit {i}")),
        value.map(|v| v.bit(i as u64)),
      )
    })
    .collect::<Result<Vec<_>, _>>()?;

  let limbs = (0..n_limbs)
    .map(|limb| {
      let mut coeff = F::ONE;
      bits[limb * LIMB_WIDTH..(limb + 1) * LIMB_WIDTH]
        .iter()
        .fold(LinearCombination::zero(), |lc, bit| {
          let c = coeff;
          coeff = coeff.double();
          lc + (c, bit.get_variable())
        })
    })
    .collect::<Vec<_>>();
  let limb_values = value.map(|v| {
    nat_to_limbs::<F>(v, LIMB_WIDTH, n_limbs).expect("witness fits the emulated field width")
  });

  Ok((
    bits,
    BigNat {
      limbs,
      limb_values,
      value: value.cloned(),
      params: BigNatParams::new(LIMB_WIDTH, n_limbs),
    },
  ))
}

/// Enforces that the bits are not all zero.
fn assert_nonzero<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  bits: &[AllocatedBit],
) -> Result<(), SynthesisError> {
  let mut any = Boolean::from(bits[0].clone());
  for (i, bit) in bits.iter().enumerate().skip(1) {
    any = Boolean::or(
      cs.namespace(|| format!("or {i}")),
      &any,
      &Boolean::from(bit.clone()),
    )?;
  }
  Boolean::enforce_equal(
    cs.namespace(|| "enforce non-zero"),
    &any,
    &Boolean::constant(true),
  )
}

/// Enforces `v < bound` given `v`'s canonical little-endian bits.
fn assert_lt<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  bits: &[AllocatedBit],
  bound: &BigInt,
) -> Result<(), SynthesisError> {
  let bools: Vec<Boolean> = bits.iter().map(|b| Boolean::from(b.clone())).collect();
  let bound_bits: Vec<bool> = (0..bits.len()).map(|i| bound.bit(i as u64)).collect();
  let lt = lt_const(cs.namespace(|| "lt"), &bools, &bound_bits)?;
  Boolean::enforce_equal(cs.namespace(|| "enforce lt"), &lt, &Boolean::constant(true))
}

/// Verifies one signature over any host field. Same statement as
/// [`crate::gadgets::ecdsa::ecdsa_p256_verify`], modulo the module's completeness caveat.
pub fn ecdsa_verify_nonnative<F, CS>(
  mut cs: CS,
  domain: &NistDomain,
  instance: Option<&EcdsaInstance>,
) -> Result<(), SynthesisError>
where
  F: PrimeField + PrimeFieldBits,
  CS: ConstraintSystem<F>,
{
  let p = Modulus::alloc(cs.namespace(|| "p"), &domain.p)?;
  let n = Modulus::alloc(cs.namespace(|| "n"), &domain.n)?;

  // y^2 + 3x === x^3 + b (mod p)
  let q = Point {
    x: alloc_fp(&p, cs.namespace(|| "q_x"), instance.map(|i| i.q_x.clone()))?,
    y: alloc_fp(&p, cs.namespace(|| "q_y"), instance.map(|i| i.q_y.clone()))?,
  };
  {
    let b = const_fp(&p, cs.namespace(|| "b"), &domain.b)?;
    let xx = mul_mod(cs.namespace(|| "q_x^2"), &q.x, &q.x, &p)?;
    let xxx = mul_mod(cs.namespace(|| "q_x^3"), &xx, &q.x, &p)?;
    let yy = mul_mod(cs.namespace(|| "q_y^2"), &q.y, &q.y, &p)?;
    assert_congruent(
      cs.namespace(|| "on curve"),
      &[(1, &yy), (3, &q.x)],
      &[(1, &xxx), (1, &b)],
      &p,
    )?;
  }

  let (r_bits, r) = alloc_bits_and_bignat(&n, cs.namespace(|| "r"), instance.map(|i| &i.r))?;
  let (s_inv_bits, s_inv) =
    alloc_bits_and_bignat(&n, cs.namespace(|| "s_inv"), instance.map(|i| &i.s_inv))?;
  let (_z_bits, z) = alloc_bits_and_bignat(&n, cs.namespace(|| "z"), instance.map(|i| &i.z))?;
  assert_lt(cs.namespace(|| "r < n"), &r_bits, &domain.n)?;
  assert_lt(cs.namespace(|| "s_inv < n"), &s_inv_bits, &domain.n)?;
  assert_nonzero(cs.namespace(|| "r != 0"), &r_bits)?;
  assert_nonzero(cs.namespace(|| "s_inv != 0"), &s_inv_bits)?;

  // u1 = z * s^{-1}, u2 = r * s^{-1}, both canonical mod n
  let u1_val = instance.map(|i| (&i.z * &i.s_inv) % &domain.n);
  let u2_val = instance.map(|i| (&i.r * &i.s_inv) % &domain.n);
  let (u1_bits, u1) = alloc_bits_and_bignat(&n, cs.namespace(|| "u1"), u1_val.as_ref())?;
  let (u2_bits, u2) = alloc_bits_and_bignat(&n, cs.namespace(|| "u2"), u2_val.as_ref())?;
  assert_lt(cs.namespace(|| "u1 < n"), &u1_bits, &domain.n)?;
  assert_lt(cs.namespace(|| "u2 < n"), &u2_bits, &domain.n)?;
  {
    let zs = mul_mod(cs.namespace(|| "z*s_inv"), &z, &s_inv, &n)?;
    assert_congruent(cs.namespace(|| "u1 def"), &[(1, &zs)], &[(1, &u1)], &n)?;
    let rs = mul_mod(cs.namespace(|| "r*s_inv"), &r, &s_inv, &n)?;
    assert_congruent(cs.namespace(|| "u2 def"), &[(1, &rs)], &[(1, &u2)], &n)?;
  }

  // R = u1 * G + u2 * Q
  let a = fixed_base_mul(cs.namespace(|| "u1*G"), &u1_bits, domain, &p)?;
  let b = variable_base_mul(cs.namespace(|| "u2*Q"), &u2_bits, &q, &p)?;
  let r_point = add_incomplete(cs.namespace(|| "u1*G + u2*Q"), &a, &b, &p)?;

  // canonicalize x(R) so the reduction below is a single exact integer identity
  let x_val = r_point.x.value.as_ref().map(|v| v % &domain.p);
  let (x_bits, x_can) = alloc_bits_and_bignat(&p, cs.namespace(|| "x(R)"), x_val.as_ref())?;
  assert_lt(cs.namespace(|| "x(R) < p"), &x_bits, &domain.p)?;
  assert_congruent(
    cs.namespace(|| "x(R) canonical"),
    &[(1, &r_point.x)],
    &[(1, &x_can)],
    &p,
  )?;
  let wrapped = AllocatedBit::alloc(
    cs.namespace(|| "x(R) >= n"),
    x_val.as_ref().map(|x| x >= &domain.n),
  )?;
  enforce_r_eq_x_mod_n(cs.namespace(|| "r = x(R) mod n"), &r, &x_can, &wrapped, &n)?;

  Ok(())
}

/// Compatibility name for the original P-256 benchmark verifier.
pub use ecdsa_verify_nonnative as ecdsa_p256_verify_nonnative;

/// Enforces `r = x mod n` for canonical `x < p` and `r < n`, as the integer identity
/// `x = r + wrapped * n`. Compare [`crate::gadgets::ecdsa::enforce_r_eq_x_mod_n`].
fn enforce_r_eq_x_mod_n<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  r: &BigNat<F>,
  x_can: &BigNat<F>,
  wrapped: &AllocatedBit,
  n: &Modulus<F>,
) -> Result<(), SynthesisError> {
  let c_n = modulus_multiple(
    &Num::new(
      wrapped
        .get_value()
        .map(|v| if v { F::ONE } else { F::ZERO }),
      LinearCombination::zero() + wrapped.get_variable(),
    ),
    n,
  );
  let rhs = r.add(&c_n)?;
  x_can.equal_when_carried_regroup(cs.namespace(|| "carry"), &rhs)
}

#[cfg(test)]
mod tests {
  use super::*;
  use ff::Field;
  use halo2curves::group::Group as _;
  use halo2curves::{secp256r1::Fq, CurveAffine};
  use nova_snark::{
    frontend::{
      num::AllocatedNum, r1cs::NovaShape, shape_cs::ShapeCS, solver::SatisfyingAssignment,
      test_cs::TestConstraintSystem,
    },
    provider::PallasEngine,
    traits::Engine,
  };
  use rand_core::OsRng;

  type E = PallasEngine;
  type F = <E as Engine>::Scalar;

  fn to_pair(p: &Secp256r1) -> (BigInt, BigInt) {
    let a = p.to_affine();
    let c = a.coordinates().unwrap();
    (to_int(c.x()), to_int(c.y()))
  }

  /// A key pair and a signature on a random digest, in the `(r, s^{-1})` form.
  fn random_instance() -> EcdsaInstance {
    let z = Fq::random(OsRng);
    let d = Fq::random(OsRng);
    let q = Secp256r1::generator() * d;
    let (r, s) = loop {
      let k = Fq::random(OsRng);
      let r_pt = (Secp256r1::generator() * k).to_affine();
      let mut wide = [0u8; 64];
      wide[..32].copy_from_slice(r_pt.coordinates().unwrap().x().to_repr().as_ref());
      let r = <Fq as ff::FromUniformBytes<64>>::from_uniform_bytes(&wide);
      let s = k.invert().unwrap() * (z + r * d);
      if !bool::from(r.is_zero()) && !bool::from(s.is_zero()) {
        break (r, s);
      }
    };
    let (q_x, q_y) = to_pair(&q);
    EcdsaInstance {
      q_x,
      q_y,
      r: to_int(&r),
      s_inv: to_int(&s.invert().unwrap()),
      z: to_int(&z),
    }
  }

  /// The emulated chord and tangent formulas agree with the reference implementation.
  #[test]
  fn emulated_group_law_matches_p256() {
    let domain = P256Domain::new();
    let g = Secp256r1::generator();
    let h = Secp256r1::generator() * Fq::random(OsRng);

    let mut cs = TestConstraintSystem::<F>::new();
    let m = Modulus::alloc(cs.namespace(|| "p"), &domain.p).unwrap();
    let alloc = |cs: &mut TestConstraintSystem<F>, name: &'static str, p: &Secp256r1| {
      let (x, y) = to_pair(p);
      Point {
        x: alloc_fp(&m, cs.namespace(|| format!("{name} x")), Some(x)).unwrap(),
        y: alloc_fp(&m, cs.namespace(|| format!("{name} y")), Some(y)).unwrap(),
      }
    };
    let g_pt = alloc(&mut cs, "g", &g);
    let h_pt = alloc(&mut cs, "h", &h);

    let sum = add_incomplete(cs.namespace(|| "add"), &g_pt, &h_pt, &m).unwrap();
    let dbl = double_incomplete(cs.namespace(|| "double"), &g_pt, &m).unwrap();

    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
    assert_eq!(
      (sum.x.value.clone().unwrap(), sum.y.value.clone().unwrap()),
      to_pair(&(g + h))
    );
    assert_eq!(
      (dbl.x.value.clone().unwrap(), dbl.y.value.clone().unwrap()),
      to_pair(&g.double())
    );
  }

  /// The `x(R) >= n` branch is out of reach of random signatures, so drive the reduction on its
  /// own; the `wrapped` bit must not be settable to anything but `[x(R) >= n]`.
  #[test]
  fn nonnative_mod_n_reduction_is_exact() {
    for domain in [NistDomain::new(), NistDomain::p384()] {
      let one = BigInt::from(1u8);
      let p_minus_n = &domain.p - &domain.n;

      // whether `(r, x)` satisfies the reduction when the prover claims `wrapped`
      let accepts = |r: &BigInt, x: &BigInt, wrapped: bool| {
        let mut cs = TestConstraintSystem::<F>::new();
        let n = Modulus::alloc(cs.namespace(|| "n"), &domain.n).unwrap();
        let (r_bits, r_bn) = alloc_bits_and_bignat(&n, cs.namespace(|| "r"), Some(r)).unwrap();
        assert_lt(cs.namespace(|| "r < n"), &r_bits, &domain.n).unwrap();
        assert_nonzero(cs.namespace(|| "r != 0"), &r_bits).unwrap();
        let (x_bits, x_bn) = alloc_bits_and_bignat(&n, cs.namespace(|| "x"), Some(x)).unwrap();
        assert_lt(cs.namespace(|| "x < p"), &x_bits, &domain.p).unwrap();
        let w = AllocatedBit::alloc(cs.namespace(|| "wrapped"), Some(wrapped)).unwrap();
        enforce_r_eq_x_mod_n(cs.namespace(|| "reduce"), &r_bn, &x_bn, &w, &n).unwrap();
        cs.is_satisfied()
      };

      // x < n: the identity, and claiming a wraparound does not help
      let small = BigInt::from(12345u32);
      assert!(accepts(&small, &small, false));
      assert!(!accepts(&small, &(&small + &one), false));
      assert!(!accepts(&small, &small, true));
      let changed_top_bit = &small + (&one << (domain.n.bits() - 1));
      assert!(!accepts(&small, &changed_top_bit, false));

      // n <= x < p: one n is subtracted, and denying the wraparound does not help
      for k in [one.clone(), &p_minus_n - &one] {
        let x = &domain.n + &k;
        assert!(accepts(&k, &x, true), "a valid x(R) >= n must verify");
        assert!(!accepts(&k, &x, false));
        assert!(!accepts(&(&k + &one), &x, true));
      }
    }
  }

  /// The R1CS shape and witness vector for one instance, over Pallas.
  fn synthesize(instance: &EcdsaInstance) -> (nova_snark::r1cs::R1CSShape<E>, Vec<F>) {
    let domain = P256Domain::new();

    let mut shape_cs = ShapeCS::<E>::new();
    ecdsa_p256_verify_nonnative(&mut shape_cs, &domain, Some(instance)).unwrap();
    let shape = shape_cs.r1cs_shape().unwrap();

    let mut wcs = SatisfyingAssignment::<E>::new();
    // variable indices must line up with the shape, as in a step circuit's synthesis
    ecdsa_p256_verify_nonnative(&mut wcs, &domain, Some(instance)).unwrap();
    let mut w = wcs.aux_assignment().to_vec();
    w.resize(shape.num_vars(), F::ZERO);
    let z = [w, vec![F::ONE], wcs.input_assignment()[1..].to_vec()].concat();
    (shape, z)
  }

  fn satisfied(shape: &nova_snark::r1cs::R1CSShape<E>, z: &[F]) -> bool {
    let (az, bz, cz) = shape.multiply_vec(z).unwrap();
    (0..shape.num_cons()).all(|i| az[i] * bz[i] == cz[i])
  }

  /// The full gadget accepts valid signatures and rejects tampered ones.
  #[test]
  #[ignore = "several million constraints; run with `cargo test --release -- --ignored`"]
  fn nonnative_verify_accepts_and_rejects() {
    let instance = random_instance();
    let (shape, z) = synthesize(&instance);
    println!(
      "non-native step: {} constraints, {} variables",
      shape.num_cons(),
      shape.num_vars()
    );
    assert!(satisfied(&shape, &z), "a valid signature must verify");

    for (name, tampered) in [
      (
        "tampered r",
        EcdsaInstance {
          r: &instance.r + BigInt::from(1u8),
          ..instance.clone()
        },
      ),
      (
        "tampered z",
        EcdsaInstance {
          z: &instance.z + BigInt::from(1u8),
          ..instance.clone()
        },
      ),
    ] {
      let (shape, z) = synthesize(&tampered);
      assert!(!satisfied(&shape, &z), "{name} must not verify");
    }
  }

  /// A RustCrypto `p256` signature satisfies the gadget, pinning the same encoding conventions
  /// the native gadget is cross-verified against.
  #[test]
  #[ignore = "several million constraints; run with `cargo test --release -- --ignored`"]
  fn nonnative_accepts_a_rustcrypto_signature() {
    use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use sha2::{Digest, Sha256};

    let digest: [u8; 32] = Sha256::digest(b"emulated P-256 ECDSA baseline").into();
    let d = Fq::random(OsRng);
    let mut d_be: [u8; 32] = d.to_repr().as_ref().try_into().unwrap();
    d_be.reverse();

    let sk = SigningKey::from_bytes(&d_be.into()).unwrap();
    let sig: Signature = sk.sign_prehash(&digest).unwrap();
    let (r_be, s_be) = sig.split_bytes();

    let (q_x, q_y) = to_pair(&(Secp256r1::generator() * d));
    let n = modulus_of::<Fq>();
    let instance = EcdsaInstance {
      q_x,
      q_y,
      r: BigInt::from_bytes_be(Sign::Plus, &r_be[..]),
      s_inv: inv_mod(&BigInt::from_bytes_be(Sign::Plus, &s_be[..]), &n),
      z: BigInt::from_bytes_be(Sign::Plus, &digest),
    };

    let (shape, z) = synthesize(&instance);
    assert!(
      satisfied(&shape, &z),
      "a reference-implementation signature must verify"
    );
  }

  /// A silent regression guard: the emulated step must stay the size the comparison reports.
  #[test]
  #[ignore = "several million constraints; run with `cargo test --release -- --ignored`"]
  fn nonnative_step_size() {
    let domain = P256Domain::new();
    let mut cs = ShapeCS::<E>::new();
    let _ = AllocatedNum::alloc(cs.namespace(|| "z0"), || Ok(F::ZERO)).unwrap();
    ecdsa_p256_verify_nonnative(&mut cs, &domain, None).unwrap();
    println!("standalone: {} constraints", cs.num_constraints());
    assert!(cs.num_constraints() > 1_000_000);
  }
}
