//! In-circuit 4-ary Merkle operations and typed-leaf hashing.

use ff::PrimeField;
use nova_snark::frontend::{
  gadgets::poseidon::Elt,
  num::{AllocatedNum, Num},
  Boolean, ConstraintSystem, SynthesisError,
};

use super::poseidon::{hash_leaf_circuit, hash_node_circuit};

fn conditional_swap<F, CS>(
  mut cs: CS,
  a: Elt<F>,
  b: Elt<F>,
  condition: &Boolean,
) -> Result<(Elt<F>, Elt<F>), SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let first = AllocatedNum::alloc(cs.namespace(|| "first"), || {
    if condition
      .get_value()
      .ok_or(SynthesisError::AssignmentMissing)?
    {
      b.val().ok_or(SynthesisError::AssignmentMissing)
    } else {
      a.val().ok_or(SynthesisError::AssignmentMissing)
    }
  })?;
  cs.enforce(
    || "first = a + condition * (b - a)",
    |_| b.lc() - &a.lc(),
    |_| condition.lc(CS::one(), F::ONE),
    |lc| lc + first.get_variable() - &a.lc(),
  );
  // A swap preserves the sum, so the second output needs no new variable.
  let second = a
    .num()
    .add(&b.num())
    .add(&Num::from(first.clone()).scale(-F::ONE));
  Ok((Elt::Allocated(first), Elt::Num(second)))
}

/// Computes a 4-ary Merkle root from a leaf, per-level sibling triples ordered as
/// `[pair sibling, other pair low, other pair high]`, and two index bits per level.
pub fn root_from_path<F, CS>(
  mut cs: CS,
  leaf: &AllocatedNum<F>,
  siblings: &[[AllocatedNum<F>; 3]],
  index_bits: &[Boolean],
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  if index_bits.len() != 2 * siblings.len() {
    return Err(SynthesisError::Unsatisfiable(
      "Merkle path needs two index bits per 4-ary level".to_owned(),
    ));
  }
  let mut node = leaf.clone();
  for (level, [adjacent, other_lo, other_hi]) in siblings.iter().enumerate() {
    let mut ns = cs.namespace(|| format!("level {level}"));
    let (in_pair, of_pair) = (&index_bits[2 * level], &index_bits[2 * level + 1]);
    // Order the node against its pair sibling, then order the two pairs.
    let (pair_lo, pair_hi) = conditional_swap(
      ns.namespace(|| "within pair"),
      node.into(),
      adjacent.clone().into(),
      in_pair,
    )?;
    let (child_0, child_2) = conditional_swap(
      ns.namespace(|| "low positions"),
      pair_lo,
      other_lo.clone().into(),
      of_pair,
    )?;
    let (child_1, child_3) = conditional_swap(
      ns.namespace(|| "high positions"),
      pair_hi,
      other_hi.clone().into(),
      of_pair,
    )?;
    node = hash_node_circuit(
      ns.namespace(|| "node"),
      &[child_0, child_1, child_2, child_3],
    )?;
  }
  Ok(node)
}

/// Computes old and new roots for an update over one unchanged authentication path.
pub fn update_roots<F, CS>(
  mut cs: CS,
  old_leaf: &AllocatedNum<F>,
  new_leaf: &AllocatedNum<F>,
  siblings: &[[AllocatedNum<F>; 3]],
  index_bits: &[Boolean],
) -> Result<(AllocatedNum<F>, AllocatedNum<F>), SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let old_root = root_from_path(cs.namespace(|| "old root"), old_leaf, siblings, index_bits)?;
  let new_root = root_from_path(cs.namespace(|| "new root"), new_leaf, siblings, index_bits)?;
  Ok((old_root, new_root))
}

/// Hashes an occupied dictionary leaf `(key, kappa, value_hi, value_lo, version, next_key)`.
#[allow(clippy::too_many_arguments)]
pub fn hash_dict_leaf<F, CS>(
  cs: CS,
  key: &AllocatedNum<F>,
  credential_commitment: &AllocatedNum<F>,
  value_hi: &AllocatedNum<F>,
  value_lo: &AllocatedNum<F>,
  version: &AllocatedNum<F>,
  next_key: &AllocatedNum<F>,
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  hash_leaf_circuit(
    cs,
    &[
      Elt::Allocated(key.clone()),
      Elt::Allocated(credential_commitment.clone()),
      Elt::Allocated(value_hi.clone()),
      Elt::Allocated(value_lo.clone()),
      Elt::Allocated(version.clone()),
      Elt::Allocated(next_key.clone()),
    ],
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::gadgets::poseidon::{hash_leaf_native, hash_node_native};
  use halo2curves::secp256r1::Fp;
  use nova_snark::frontend::{test_cs::TestConstraintSystem, AllocatedBit};

  fn leaves() -> [Fp; 4] {
    [1, 2, 3, 4].map(|i| hash_leaf_native(&[Fp::from(i); 6]))
  }

  /// The sibling triple for `slot` in a single 4-ary node, in circuit order.
  fn sibling_triple(leaves: &[Fp; 4], slot: usize) -> [Fp; 3] {
    let other = (slot & 2) ^ 2;
    [leaves[slot ^ 1], leaves[other], leaves[other + 1]]
  }

  /// The slot's two index bits, low first.
  fn slot_bits<CS: ConstraintSystem<Fp>>(mut cs: CS, slot: usize) -> Vec<Boolean> {
    (0..2)
      .map(|i| {
        AllocatedBit::alloc(
          cs.namespace(|| format!("bit {i}")),
          Some((slot >> i) & 1 == 1),
        )
        .map(Boolean::from)
        .unwrap()
      })
      .collect()
  }

  /// Every slot position reconstructs the node root, and an update over one path produces the
  /// roots of the old and the changed leaf.
  #[test]
  fn paths_reconstruct_the_root_and_updates_replace_the_leaf() {
    let leaves = leaves();
    let expected = hash_node_native(leaves);
    let mut hash_cs = TestConstraintSystem::<Fp>::new();
    let children = leaves.map(|value| {
      AllocatedNum::alloc(hash_cs.namespace(|| format!("child {value:?}")), || {
        Ok(value)
      })
      .unwrap()
      .into()
    });
    hash_node_circuit(hash_cs.namespace(|| "node"), &children).unwrap();
    for slot in 0..4 {
      let mut cs = TestConstraintSystem::<Fp>::new();
      let leaf = AllocatedNum::alloc(cs.namespace(|| "leaf"), || Ok(leaves[slot])).unwrap();
      let siblings = sibling_triple(&leaves, slot).map(|value| {
        AllocatedNum::alloc(cs.namespace(|| format!("sibling {value:?}")), || Ok(value)).unwrap()
      });
      let bits = slot_bits(cs.namespace(|| "index"), slot);
      let root = root_from_path(cs.namespace(|| "path"), &leaf, &[siblings], &bits).unwrap();
      assert_eq!(root.get_value(), Some(expected), "slot {slot}");
      assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
      // Two Boolean constraints and three swaps, in addition to the node hash.
      assert_eq!(cs.num_constraints(), hash_cs.num_constraints() + 5);
    }

    let slot = 2;
    let new = hash_leaf_native(&[Fp::from(9); 6]);
    let mut new_leaves = leaves;
    new_leaves[slot] = new;
    let mut cs = TestConstraintSystem::<Fp>::new();
    let old_a = AllocatedNum::alloc(cs.namespace(|| "old"), || Ok(leaves[slot])).unwrap();
    let new_a = AllocatedNum::alloc(cs.namespace(|| "new"), || Ok(new)).unwrap();
    let siblings = sibling_triple(&leaves, slot).map(|value| {
      AllocatedNum::alloc(cs.namespace(|| format!("sibling {value:?}")), || Ok(value)).unwrap()
    });
    let bits = slot_bits(cs.namespace(|| "index"), slot);
    let (old_root, new_root) = update_roots(
      cs.namespace(|| "update"),
      &old_a,
      &new_a,
      &[siblings],
      &bits,
    )
    .unwrap();
    assert_eq!(old_root.get_value(), Some(expected));
    assert_eq!(new_root.get_value(), Some(hash_node_native(new_leaves)));
    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  }
}
