//! Host arithmetic and fixed-generator tables for native NIST verification.
use std::sync::OnceLock;

use ff::{Field, PrimeField, PrimeFieldBits};
use halo2curves::{
  group::{Curve, Group},
  jerry384::Fp as Fp384,
  secp256r1::{Fp, Secp256r1, Secp256r1Affine},
  CurveAffine,
};
use nova_snark::frontend::AllocatedBit;
use p384::elliptic_curve::{
  bigint::Encoding,
  sec1::{FromEncodedPoint, ToEncodedPoint},
  Curve as _,
};

pub(super) const P256_ORDER: [u64; 4] = [
  0xf3b9_cac2_fc63_2551,
  0xbce6_faad_a717_9e84,
  0xffff_ffff_ffff_ffff,
  0xffff_ffff_0000_0000,
];

type Witness<F> = fn(
  Option<F>,
  Option<F>,
  &[AllocatedBit],
  &[AllocatedBit],
  &[AllocatedBit],
) -> Option<(F, F, bool)>;

pub(super) struct Domain<F> {
  pub order: F,
  pub order_bits: Vec<bool>,
  pub gap_bits: Vec<bool>,
  pub b: F,
  pub tables: Vec<[(F, F); 4]>,
  pub constants: [(F, F); 3],
  pub witness: Witness<F>,
}

fn domain<F: PrimeFieldBits, P: Group>(
  order: F,
  gap_width: usize,
  coordinates: impl Fn(P) -> (F, F),
  witness: Witness<F>,
) -> Domain<F> {
  let mut base = P::generator();
  let (gx, gy) = coordinates(base);
  let b = gy.square() - gx.square() * gx + F::from(3) * gx;
  let mut offset = P::identity();
  let tables = (0..F::NUM_BITS / 2 - 1)
    .map(|_| {
      offset += base;
      let mut point = base;
      let row = std::array::from_fn(|_| {
        let xy = coordinates(point);
        point += base;
        xy
      });
      base = base.double().double();
      row
    })
    .collect();
  offset += base;
  let gap = (-order).to_le_bits();
  assert!(gap[gap_width..].not_any());
  Domain {
    order,
    order_bits: order
      .to_le_bits()
      .iter()
      .by_vals()
      .take(F::NUM_BITS as usize)
      .collect(),
    gap_bits: gap[..gap_width].iter().by_vals().collect(),
    b,
    tables,
    constants: [
      coordinates(base),
      coordinates(-offset),
      coordinates(base.double()),
    ],
    witness,
  }
}

pub(super) fn bits_to_scalar<S: PrimeField>(bits: &[AllocatedBit]) -> Option<S> {
  bits.iter().rev().try_fold(S::ZERO, |acc, bit| {
    bit
      .get_value()
      .map(|b| acc.double() + S::from(u64::from(b)))
  })
}

fn nonce<P: Group>(q: P, r: &[AllocatedBit], s: &[AllocatedBit], z: &[AllocatedBit]) -> Option<P> {
  let inv = Option::<P::Scalar>::from(bits_to_scalar::<P::Scalar>(s)?.invert())?;
  Some(
    P::generator() * (bits_to_scalar::<P::Scalar>(z)? * inv)
      + q * (bits_to_scalar::<P::Scalar>(r)? * inv),
  )
}

pub(super) fn p256_domain() -> &'static Domain<Fp> {
  static DOMAIN: OnceLock<Domain<Fp>> = OnceLock::new();
  DOMAIN.get_or_init(|| {
    let coords = |p: Secp256r1| {
      let a = p.to_affine();
      let xy = a.coordinates().unwrap();
      (*xy.x(), *xy.y())
    };
    domain(Fp::from_raw(P256_ORDER), 128, coords, |x, y, r, s, z| {
      let q = Option::<Secp256r1Affine>::from(Secp256r1Affine::from_xy(x?, y?))?;
      let p = nonce(Secp256r1::from(q), r, s, z)?;
      let a = p.to_affine();
      a.coordinates().map(|xy| (*xy.x(), *xy.y(), false)).into()
    })
  })
}

fn p384_xy(p: p384::ProjectivePoint) -> Option<(Fp384, Fp384)> {
  let enc = p.to_affine().to_encoded_point(false);
  Some((
    Fp384::from_bytes(enc.x()?.as_ref()).unwrap(),
    Fp384::from_bytes(enc.y()?.as_ref()).unwrap(),
  ))
}

pub(super) fn p384_domain() -> &'static Domain<Fp384> {
  static DOMAIN: OnceLock<Domain<Fp384>> = OnceLock::new();
  DOMAIN.get_or_init(|| {
    let order = Fp384::from_bytes(&p384::NistP384::ORDER.to_be_bytes()).unwrap();
    domain(
      order,
      190,
      |p| p384_xy(p).unwrap(),
      |x, y, r, s, z| {
        let key = p384::EncodedPoint::from_affine_coordinates(
          &x?.to_bytes().into(),
          &y?.to_bytes().into(),
          false,
        );
        let q = Option::<p384::AffinePoint>::from(p384::AffinePoint::from_encoded_point(&key))?;
        let (x, y) = p384_xy(nonce(p384::ProjectivePoint::from(q), r, s, z)?)?;
        Some((x, y, false))
      },
    )
  })
}
