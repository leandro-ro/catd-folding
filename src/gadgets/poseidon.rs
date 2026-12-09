//! Domain-separated Poseidon hashing shared by native commitments and R1CS gadgets.

use std::{
  any::{Any, TypeId},
  collections::HashMap,
  sync::{Arc, OnceLock, RwLock},
};

use ff::PrimeField;
use generic_array::typenum::{U2, U4, U6};
use nova_snark::frontend::{
  gadgets::poseidon::{
    Elt, IOPattern, PoseidonConstants, Simplex, Sponge, SpongeAPI, SpongeCircuit, SpongeOp,
    SpongeTrait, Strength,
  },
  num::AllocatedNum,
  ConstraintSystem, SynthesisError,
};

/// Domain for internal 4-ary Merkle nodes.
pub const MERKLE_NODE_DOMAIN: u32 = 0x4d_4e_01;
/// Domain for the unoccupied dictionary leaf, the typed encoding of an unwritten key.
pub const DICT_EMPTY_DOMAIN: u32 = 0x44_43_00;
/// Domain for an occupied dictionary leaf.
pub const DICT_LEAF_DOMAIN: u32 = 0x44_43_01;
/// Domain for deriving a dictionary key from canonical identifier bytes.
pub const DID_DOMAIN: u32 = 0x44_49_01;
/// Domain for committing to the configured issuer key.
pub const ISSUER_DOMAIN: u32 = 0x49_53_01;
/// Domain for the credential-key commitment a leaf stores in place of the key.
pub const CRED_KEY_DOMAIN: u32 = 0x43_4b_01;
/// Domain for the digest an issuer signs to certify an identifier and its credential key.
pub const CREDENTIAL_DOMAIN: u32 = 0x43_52_01;
/// Domain for the digest a holder signs to authorize one write.
pub const WRITE_DOMAIN: u32 = 0x57_52_01;
/// Domain for public protocol parameters.
pub const PARAMETERS_DOMAIN: u32 = 0x50_41_01;
/// Domain for the deployment identifier.
pub const DEPLOYMENT_DOMAIN: u32 = 0x44_45_01;
/// Domain for the genesis history commitment, `Hash(deployment)`.
pub const HISTORY_INIT_DOMAIN: u32 = 0x48_49_01;
/// Domain for extending the history commitment, `Hash(mapCom', historyHash)`.
pub const HISTORY_EXTEND_DOMAIN: u32 = 0x48_45_01;

pub const HASH_SUITE_VERSION: u64 = 4;
pub const LEAF_SPONGE_RATE: usize = 6;

type ConstantsCache = RwLock<HashMap<(TypeId, usize), Arc<dyn Any + Send + Sync>>>;

fn cached<F: PrimeField, T: Any + Send + Sync>(arity: usize, derive: impl FnOnce() -> T) -> Arc<T> {
  static CACHE: OnceLock<ConstantsCache> = OnceLock::new();
  let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
  let key = (TypeId::of::<F>(), arity);
  if let Some(constants) = cache
    .read()
    .expect("constants cache is not poisoned")
    .get(&key)
  {
    return Arc::downcast(constants.clone()).expect("cache entry has the requested type");
  }
  let constants = Arc::new(derive());
  cache
    .write()
    .expect("constants cache is not poisoned")
    .entry(key)
    .or_insert_with(|| constants.clone() as Arc<dyn Any + Send + Sync>);
  constants
}

/// Returns the process-wide cached rate-two sponge constants for `F` (deriving them costs
/// milliseconds).
pub fn sponge_constants<F: PrimeField>() -> Arc<PoseidonConstants<F, U2>> {
  cached::<F, _>(2, || Sponge::<F, U2>::api_constants(Strength::Standard))
}

/// Returns the process-wide cached rate-four sponge constants for `F`, used by 4-ary tree nodes.
pub fn sponge_constants4<F: PrimeField>() -> Arc<PoseidonConstants<F, U4>> {
  cached::<F, _>(4, || Sponge::<F, U4>::api_constants(Strength::Standard))
}

/// Hashes field elements with the width-three Poseidon sponge; the transcript commits to both the
/// I/O pattern and `domain`.
pub fn hash_native<F: PrimeField>(domain: u32, input: &[F]) -> F {
  let constants = sponge_constants::<F>();
  let mut sponge = Sponge::new_with_constants(&constants, Simplex);
  let pattern = IOPattern(vec![
    SpongeOp::Absorb(input.len() as u32),
    SpongeOp::Squeeze(1),
  ]);
  let mut acc = ();
  sponge.start(pattern, Some(domain), &mut acc);
  SpongeAPI::absorb(&mut sponge, input.len() as u32, input, &mut acc);
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut acc)[0];
  sponge
    .finish(&mut acc)
    .expect("the fixed sponge pattern is consumed");
  output
}

/// Circuit counterpart of [`hash_native`], using the same Nova-T256 sponge transcript.
pub fn hash_circuit<F, CS>(
  mut cs: CS,
  domain: u32,
  input: &[Elt<F>],
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let constants = sponge_constants::<F>();
  let pattern = IOPattern(vec![
    SpongeOp::Absorb(input.len() as u32),
    SpongeOp::Squeeze(1),
  ]);
  let mut ns = cs.namespace(|| "poseidon sponge");
  let mut sponge = SpongeCircuit::new_with_constants(&constants, Simplex);
  sponge.set_compact(true);
  sponge.start(pattern, Some(domain), &mut ns);
  SpongeAPI::absorb(&mut sponge, input.len() as u32, input, &mut ns);
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut ns);
  sponge
    .finish(&mut ns)
    .expect("the fixed sponge pattern is consumed");
  let digest = output[0].ensure_allocated(&mut ns.namespace(|| "digest"));
  digest
}

/// Native hash of an internal 4-ary Merkle node, children in slot order.
pub fn hash_node_native<F: PrimeField>(children: [F; 4]) -> F {
  let constants = sponge_constants4::<F>();
  let mut sponge = Sponge::new_with_constants(&constants, Simplex);
  let pattern = IOPattern(vec![SpongeOp::Absorb(4), SpongeOp::Squeeze(1)]);
  let mut acc = ();
  sponge.start(pattern, Some(MERKLE_NODE_DOMAIN), &mut acc);
  SpongeAPI::absorb(&mut sponge, 4, &children, &mut acc);
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut acc)[0];
  sponge
    .finish(&mut acc)
    .expect("the fixed sponge pattern is consumed");
  output
}

/// Circuit hash of an internal 4-ary Merkle node, children in slot order.
pub fn hash_node_circuit<F, CS>(
  mut cs: CS,
  children: &[Elt<F>; 4],
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let constants = sponge_constants4::<F>();
  let pattern = IOPattern(vec![SpongeOp::Absorb(4), SpongeOp::Squeeze(1)]);
  let mut ns = cs.namespace(|| "poseidon node sponge");
  let mut sponge = SpongeCircuit::new_with_constants(&constants, Simplex);
  sponge.start(pattern, Some(MERKLE_NODE_DOMAIN), &mut ns);
  SpongeAPI::absorb(&mut sponge, 4, children, &mut ns);
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut ns);
  sponge
    .finish(&mut ns)
    .expect("the fixed sponge pattern is consumed");
  let digest = output[0].ensure_allocated(&mut ns.namespace(|| "digest"));
  digest
}

fn leaf_sponge_constants<F: PrimeField>() -> Arc<PoseidonConstants<F, U6>> {
  cached::<F, _>(LEAF_SPONGE_RATE, || {
    Sponge::<F, U6>::api_constants(Strength::Standard)
  })
}

pub fn hash_leaf_native<F: PrimeField>(input: &[F; LEAF_SPONGE_RATE]) -> F {
  let constants = leaf_sponge_constants::<F>();
  let mut sponge = Sponge::new_with_constants(&constants, Simplex);
  let pattern = IOPattern(vec![
    SpongeOp::Absorb(LEAF_SPONGE_RATE as u32),
    SpongeOp::Squeeze(1),
  ]);
  sponge.start(pattern, Some(DICT_LEAF_DOMAIN), &mut ());
  SpongeAPI::absorb(&mut sponge, LEAF_SPONGE_RATE as u32, input, &mut ());
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut ())[0];
  sponge
    .finish(&mut ())
    .expect("the fixed leaf pattern is consumed");
  output
}

pub fn hash_leaf_circuit<F, CS>(
  mut cs: CS,
  input: &[Elt<F>; LEAF_SPONGE_RATE],
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let constants = leaf_sponge_constants::<F>();
  let pattern = IOPattern(vec![
    SpongeOp::Absorb(LEAF_SPONGE_RATE as u32),
    SpongeOp::Squeeze(1),
  ]);
  let mut ns = cs.namespace(|| "poseidon leaf sponge");
  let mut sponge = SpongeCircuit::new_with_constants(&constants, Simplex);
  sponge.start(pattern, Some(DICT_LEAF_DOMAIN), &mut ns);
  SpongeAPI::absorb(&mut sponge, LEAF_SPONGE_RATE as u32, input, &mut ns);
  let output = SpongeAPI::squeeze(&mut sponge, 1, &mut ns);
  sponge
    .finish(&mut ns)
    .expect("the fixed leaf pattern is consumed");
  let digest = output[0].ensure_allocated(&mut ns.namespace(|| "digest"));
  digest
}

#[cfg(test)]
mod tests {
  use super::*;
  use ff::Field;
  use halo2curves::secp256r1::Fp;
  use nova_snark::frontend::test_cs::TestConstraintSystem;

  #[test]
  fn native_and_circuit_hashes_match() {
    // Every (domain, arity) shape the protocol hashes with the rate-two sponge.
    for (domain, preimage) in [
      (DICT_EMPTY_DOMAIN, vec![]),
      (ISSUER_DOMAIN, vec![Fp::from(13), Fp::from(17)]),
      (
        CRED_KEY_DOMAIN,
        vec![Fp::from(19), Fp::from(23), Fp::from(27)],
      ),
      (DID_DOMAIN, vec![Fp::from(29), Fp::from(31)]),
      (CREDENTIAL_DOMAIN, (1..=4).map(Fp::from).collect::<Vec<_>>()),
      (WRITE_DOMAIN, (1..=6).map(Fp::from).collect::<Vec<_>>()),
      (
        PARAMETERS_DOMAIN,
        (1..=18).map(Fp::from).collect::<Vec<_>>(),
      ),
      (DEPLOYMENT_DOMAIN, (1..=6).map(Fp::from).collect::<Vec<_>>()),
      (HISTORY_INIT_DOMAIN, vec![Fp::from(37)]),
      (HISTORY_EXTEND_DOMAIN, vec![Fp::from(41), Fp::from(43)]),
    ] {
      let expected = hash_native(domain, &preimage);
      let mut cs = TestConstraintSystem::<Fp>::new();
      let allocated = preimage
        .iter()
        .enumerate()
        .map(|(i, value)| {
          AllocatedNum::alloc(cs.namespace(|| format!("input {i}")), || Ok(*value))
            .map(Elt::Allocated)
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
      let actual = hash_circuit(cs.namespace(|| "hash"), domain, &allocated).unwrap();
      assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
      assert_eq!(actual.get_value(), Some(expected));
    }
  }

  #[test]
  fn node_hash_matches_between_native_and_circuit() {
    let children = [Fp::from(3), Fp::from(5), Fp::from(7), Fp::from(11)];
    let expected = hash_node_native(children);
    let mut cs = TestConstraintSystem::<Fp>::new();
    let allocated = children.map(|value| {
      AllocatedNum::alloc(cs.namespace(|| format!("child {value:?}")), || Ok(value))
        .unwrap()
        .into()
    });
    let actual = hash_node_circuit(cs.namespace(|| "node"), &allocated).unwrap();
    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
    assert_eq!(actual.get_value(), Some(expected));
  }

  /// The leaf sponge's fixed vectors pin the suite; the circuit agrees natively and under Nova's
  /// inputization layout.
  #[test]
  fn leaf_sponge_matches_native_and_nova_witness_layout() {
    use nova_snark::{
      frontend::{
        r1cs::{NovaShape, NovaWitness},
        shape_cs::ShapeCS,
        solver::SatisfyingAssignment,
      },
      provider::T256Engine,
      r1cs::R1CSShape,
      traits::snark::default_ck_hint,
    };
    fn synthesize<CS: ConstraintSystem<Fp>>(cs: &mut CS, values: [Fp; 6]) -> AllocatedNum<Fp> {
      let input = std::array::from_fn(|i| {
        Elt::Allocated(
          AllocatedNum::alloc(cs.namespace(|| format!("field {i}")), || Ok(values[i])).unwrap(),
        )
      });
      let output = hash_leaf_circuit(cs.namespace(|| "leaf"), &input).unwrap();
      output.inputize(cs.namespace(|| "output")).unwrap();
      output.inputize(cs.namespace(|| "output copy")).unwrap();
      output
    }
    let constants = leaf_sponge_constants::<Fp>();
    assert_eq!(
      (constants.arity(), constants.width()),
      (LEAF_SPONGE_RATE, 7)
    );
    let mut shape_cs = ShapeCS::<T256Engine>::new();
    synthesize(&mut shape_cs, [Fp::ZERO; 6]);
    let shape = shape_cs.r1cs_shape().unwrap();
    let ck = R1CSShape::commitment_key(&[&shape], &[&*default_ck_hint()]).unwrap();
    for (values, limbs) in [
      (
        [Fp::ZERO; 6],
        [
          0xf2571c1d521865f6,
          0x200dea739078e29a,
          0x464c9bef11c5a94f,
          0x48911f03801f194a,
        ],
      ),
      (
        [1, 2, 3, 4, 5, 6].map(Fp::from),
        [
          0x77c3022947e007b2,
          0x57f567bffe9850d6,
          0x2bb0575d40e3c1a5,
          0xce00ac1548f2e774,
        ],
      ),
      (
        [-Fp::ONE; 6],
        [
          0x76cd3b79e7aa75f1,
          0xda51ac60af597d2a,
          0x2a51a2a4f72ad036,
          0xe9fa3cff446c75e6,
        ],
      ),
    ] {
      let expected = Fp::from_raw(limbs);
      assert_eq!(hash_leaf_native(&values), expected);
      assert_ne!(expected, hash_native(DICT_LEAF_DOMAIN, &values));
      assert_ne!(hash_leaf_native(&values.map(|v| v + Fp::ONE)), expected);
      let mut witness_cs = SatisfyingAssignment::<T256Engine>::new();
      let output = synthesize(&mut witness_cs, values);
      assert_eq!(output.get_value(), Some(expected));
      let (instance, witness) = witness_cs.r1cs_instance_and_witness(&shape, &ck).unwrap();
      assert!(shape.is_sat(&ck, &instance, &witness).is_ok());
    }
  }

  #[test]
  fn domains_and_arities_separate_equal_preimages() {
    let input = [Fp::from(9), Fp::from(13)];
    assert_ne!(
      hash_native(ISSUER_DOMAIN, &input),
      hash_native(CRED_KEY_DOMAIN, &input)
    );
    // The sponge transcript commits to the absorb count, so zero-padding does not collide.
    assert_ne!(
      hash_native(ISSUER_DOMAIN, &input),
      hash_native(ISSUER_DOMAIN, &[input[0], input[1], Fp::ZERO])
    );
    // An occupied leaf never collides with the empty leaf or an internal node.
    let leaf = [1, 2, 3, 4, 5, 6].map(Fp::from);
    assert_ne!(hash_leaf_native(&leaf), hash_native(DICT_EMPTY_DOMAIN, &[]));
    assert_ne!(
      hash_leaf_native(&leaf),
      hash_node_native([leaf[0], leaf[1], leaf[2], leaf[3]])
    );
  }
}
