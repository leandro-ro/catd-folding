use super::*;
use crate::gadgets::encoding::alloc_bytes_be;
use ff::Field;
use nova_snark::{
  frontend::test_cs::TestConstraintSystem,
  nova::{PublicParams, RecursiveSNARK},
  provider::{Jerry384Engine, T384Engine},
  traits::{circuit::StepCircuit, snark::default_ck_hint},
};
use p384::{
  ecdsa::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature, SigningKey, VerifyingKey,
  },
  elliptic_curve::{
    bigint::Encoding,
    ops::Reduce,
    sec1::{FromEncodedPoint, ToEncodedPoint},
    Curve as _,
  },
  AffinePoint, EncodedPoint, NistP384, ProjectivePoint, Scalar, U384,
};
use sha2::{Digest, Sha384};

type F = Fp384;
type E = Jerry384Engine;

#[derive(Clone)]
struct SignedDigest {
  q: (F, F),
  r: [u8; 48],
  s: [u8; 48],
  digest: [u8; 48],
}

impl SignedDigest {
  fn new(key: &VerifyingKey, sig: Signature, digest: [u8; 48]) -> Self {
    key.verify_prehash(&digest, &sig).unwrap();
    let enc = key.to_encoded_point(false);
    let (r, s) = sig.split_bytes();
    Self {
      q: (
        F::from_bytes(enc.x().unwrap().as_ref()).unwrap(),
        F::from_bytes(enc.y().unwrap().as_ref()).unwrap(),
      ),
      r: r.into(),
      s: s.into(),
      digest,
    }
  }

  fn signed() -> Self {
    let digest: [u8; 48] = Sha384::digest(b"Tom/Jerry-384 native ECDSA").into();
    let key = SigningKey::from_slice(&[0x34; 48]).unwrap();
    let sig = key.sign_prehash(&digest).unwrap();
    Self::new(key.verifying_key(), sig, digest)
  }

  fn encoded_key(&self) -> EncodedPoint {
    EncodedPoint::from_affine_coordinates(
      &self.q.0.to_bytes().into(),
      &self.q.1.to_bytes().into(),
      false,
    )
  }

  fn host_accepts(&self) -> bool {
    VerifyingKey::from_encoded_point(&self.encoded_key()).is_ok_and(|vk| {
      Signature::from_scalars(self.r, self.s)
        .is_ok_and(|sig| vk.verify_prehash(&self.digest, &sig).is_ok())
    })
  }

  fn accepts(&self, enabled: bool, inverse: bool) -> (bool, usize) {
    let mut cs = TestConstraintSystem::<F>::new();
    let qx = AllocatedNum::alloc_infallible(cs.namespace(|| "Qx"), || self.q.0);
    let qy = AllocatedNum::alloc_infallible(cs.namespace(|| "Qy"), || self.q.1);
    let r = bits(cs.namespace(|| "r"), &self.r);
    let z = bits(cs.namespace(|| "digest"), &self.digest);
    let s = bits(cs.namespace(|| "s"), &self.s);
    if inverse {
      ecdsa_p384_verify::<E, _>(cs.namespace(|| "verify"), &qx, &qy, &r, &s, &z).unwrap();
    } else {
      let enabled = AllocatedBit::alloc(cs.namespace(|| "enabled"), Some(enabled)).unwrap();
      ecdsa_p384_verify_standard_gated::<E, _>(
        cs.namespace(|| "verify"),
        &qx,
        &qy,
        &r,
        &s,
        &z,
        &Boolean::from(enabled),
      )
      .unwrap();
    }
    (cs.is_satisfied(), cs.num_constraints())
  }
}

fn bits<CS: ConstraintSystem<F>>(cs: CS, bytes: &[u8; 48]) -> Vec<AllocatedBit> {
  let mut bits = alloc_bytes_be(cs, bytes).unwrap();
  bits.reverse();
  bits
}

#[test]
fn standard_inverse_and_gated_match_rustcrypto() {
  let case = SignedDigest::signed();
  let (valid, shape) = case.accepts(true, false);
  assert!(valid);
  let s = Scalar::from_repr(case.s.into()).unwrap();
  let inverse = SignedDigest {
    s: s.invert().unwrap().to_repr().into(),
    ..case.clone()
  };
  assert!(inverse.accepts(true, true).0);
  let high_or_low_twin = SignedDigest {
    s: (-s).to_repr().into(),
    ..case.clone()
  };
  assert!(high_or_low_twin.host_accepts() && high_or_low_twin.accepts(true, false).0);

  let mut altered = case.clone();
  altered.digest[0] ^= 0x80;
  assert!(!altered.host_accepts());
  assert_eq!(altered.accepts(true, false), (false, shape));
  assert_eq!(altered.accepts(false, false), (true, shape));
  assert!(
    !SignedDigest {
      digest: altered.digest,
      ..inverse.clone()
    }
    .accepts(true, true)
    .0
  );

  for bad in [[0; 48], NistP384::ORDER.to_be_bytes(), [0xff; 48]] {
    for case in [
      SignedDigest {
        r: bad,
        ..case.clone()
      },
      SignedDigest {
        s: bad,
        ..case.clone()
      },
    ] {
      assert!(!case.host_accepts());
      assert!(!case.accepts(false, false).0);
      assert!(!case.accepts(true, true).0);
    }
  }
  for q in [(F::ZERO, F::ZERO), (F::ONE, F::ONE)] {
    let bad = SignedDigest { q, ..case.clone() };
    assert!(!bad.host_accepts());
    assert!(!bad.accepts(false, false).0);
    assert!(!bad.accepts(true, true).0);
  }

  // Q = G, z = -1 and r = s = 1 give R = O, even though all scalars are in range.
  let g = AffinePoint::GENERATOR.to_encoded_point(false);
  let infinity = SignedDigest {
    q: (
      F::from_bytes(g.x().unwrap().as_ref()).unwrap(),
      F::from_bytes(g.y().unwrap().as_ref()).unwrap(),
    ),
    r: Scalar::ONE.to_repr().into(),
    s: Scalar::ONE.to_repr().into(),
    digest: (-Scalar::ONE).to_repr().into(),
  };
  assert!(!infinity.host_accepts());
  assert!(!infinity.accepts(false, false).0);
  assert!(!infinity.accepts(true, true).0);
}

#[test]
fn subtraction_checks_the_full_remainder() {
  let domain = p384_domain();
  let gap = -domain.order;
  assert_eq!(domain.gap_bits.len(), 190);
  assert_eq!(domain.gap_bits.last(), Some(&true));
  let x = -F::ONE;
  let remainder = gap - F::ONE;
  let high_bit = F::from(2).pow_vartime([190]);
  for (r, failure) in [
    (remainder, None),
    (gap, Some("subtraction has a low in-range remainder")),
    (remainder + high_bit, Some("subtraction has no field wrap")),
  ] {
    let mut cs = TestConstraintSystem::new();
    let r = bits(cs.namespace(|| "r"), &r.to_bytes());
    let packed = le_bits_to_num(cs.namespace(|| "pack"), &r).unwrap();
    let x = AllocatedNum::alloc_infallible(cs.namespace(|| "x"), || x);
    let booleans: Vec<_> = r.into_iter().map(Boolean::from).collect();
    enforce_r_eq_x_mod_n(
      &mut cs,
      domain,
      &packed,
      &booleans,
      &x,
      &Boolean::constant(true),
    )
    .unwrap();
    assert_eq!(cs.which_is_unsatisfied(), failure);
  }
}

// Construct a valid signature with x(R) = n + r. Even the largest possible digest is valid.
#[test]
fn signature_with_nonce_x_above_order() {
  let n = F::from_bytes(&NistP384::ORDER.to_be_bytes()).unwrap();
  let (r, nonce) = (1..100u64)
    .find_map(|r| {
      let mut sec1 = [0; 49];
      sec1[0] = 2;
      sec1[1..].copy_from_slice(&(n + F::from(r)).to_bytes());
      let enc = EncodedPoint::from_bytes(sec1).unwrap();
      Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&enc))
        .map(|point| (Scalar::from(r), ProjectivePoint::from(point)))
    })
    .unwrap();
  let digest = [0xff; 48];
  let z = <Scalar as Reduce<U384>>::reduce_bytes(&digest.into());
  let s = Scalar::from(7u64);
  let q = (nonce * s - ProjectivePoint::GENERATOR * z) * r.invert().unwrap();
  let key = VerifyingKey::from_affine(q.to_affine()).unwrap();
  let sig = Signature::from_scalars(r.to_repr(), s.to_repr()).unwrap();
  let case = SignedDigest::new(&key, sig, digest);
  assert!(case.accepts(true, false).0);
  assert!(
    SignedDigest {
      s: s.invert().unwrap().to_repr().into(),
      ..case
    }
    .accepts(true, true)
    .0
  );
}

#[test]
fn generator_windows_match_rustcrypto_at_boundaries() {
  use num_bigint::BigUint;
  let order = BigUint::from_bytes_be(&NistP384::ORDER.to_be_bytes());
  let b = BigUint::from(1u8) << 382usize;
  assert!(&b + 4u8 * (&b - 1u8) / 3u8 < order);
  for scalar in [
    BigUint::from(0u8),
    BigUint::from(1u8),
    &b - 1u8,
    b.clone(),
    &b << 1usize,
    &order - 1u8,
    order.clone(),
    &order + 1u8,
    (&b << 2usize) - 1u8,
  ] {
    let bytes = scalar.to_bytes_be();
    let mut raw = [0; 48];
    raw[48 - bytes.len()..].copy_from_slice(&bytes);
    let mut cs = TestConstraintSystem::new();
    let bits = bits(cs.namespace(|| "bits"), &raw);
    let pt = p384_generator_mul::<E, _>(cs.namespace(|| "multiply"), &bits).unwrap();
    let expected = (ProjectivePoint::GENERATOR
      * <Scalar as Reduce<U384>>::reduce_bytes(&raw.into()))
    .to_affine()
    .to_encoded_point(false);
    assert_eq!(
      pt.is_infinity.get_value(),
      Some(F::from(expected.is_identity() as u64))
    );
    if !expected.is_identity() {
      assert_eq!(
        pt.x.get_value().unwrap().to_bytes().as_slice(),
        &expected.x().unwrap()[..]
      );
      assert_eq!(
        pt.y.get_value().unwrap().to_bytes().as_slice(),
        &expected.y().unwrap()[..]
      );
    }
    assert!(cs.is_satisfied());
  }
}

// The public state binds the verification key and the full digest, including values >= p.
impl StepCircuit<F> for SignedDigest {
  fn arity(&self) -> usize {
    4
  }
  fn synthesize<CS: ConstraintSystem<F>>(
    &self,
    cs: &mut CS,
    state: &[AllocatedNum<F>],
  ) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
    let r = bits(cs.namespace(|| "r"), &self.r);
    let s = bits(cs.namespace(|| "s"), &self.s);
    let digest = bits(cs.namespace(|| "digest"), &self.digest);
    for (i, half) in digest.chunks_exact(192).enumerate() {
      let n = le_bits_to_num(cs.namespace(|| format!("digest half {i}")), half)?;
      cs.enforce(
        || format!("bind half {i}"),
        |lc| lc + n.get_variable() - state[2 + i].get_variable(),
        |lc| lc + CS::one(),
        |lc| lc,
      );
    }
    ecdsa_p384_verify_standard::<E, _>(
      cs.namespace(|| "signature"),
      &state[0],
      &state[1],
      &r,
      &s,
      &digest,
    )?;
    Ok(state.to_vec())
  }
}

#[test]
fn p384_sha384_signature_verifies_inside_nova() {
  let step = SignedDigest::signed();
  let half = |bytes: &[u8]| {
    bytes.iter().fold(F::ZERO, |acc, &b| {
      acc * F::from(256) + F::from(u64::from(b))
    })
  };
  let state = [
    step.q.0,
    step.q.1,
    half(&step.digest[24..]),
    half(&step.digest[..24]),
  ];
  let pp = PublicParams::<T384Engine, E, _>::setup(&step, &*default_ck_hint(), &*default_ck_hint())
    .unwrap();
  let mut proof = RecursiveSNARK::new(&pp, &step, &state).unwrap();
  for _ in 0..2 {
    proof.prove_step(&pp, &step).unwrap();
  }
  assert_eq!(proof.verify(&pp, 2, &state).unwrap(), state);
  let mut other = state;
  other[3] += F::ONE;
  assert!(proof.verify(&pp, 2, &other).is_err());
}
