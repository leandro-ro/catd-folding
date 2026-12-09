//! Fixed-shape circuit for first and subsequent authorized writes.

use super::super::profile::{verify_signature, Fp, JerryEngine};
use ff::Field;
use nova_snark::{
  frontend::{
    gadgets::poseidon::Elt, num::AllocatedNum, AllocatedBit, Boolean, ConstraintSystem,
    SynthesisError,
  },
  gadgets::utils::{alloc_num_equals, le_bits_to_num},
  traits::circuit::StepCircuit,
};

use super::super::{
  commitment::{
    dict::{empty_leaf_hash, DictKey, DictLeaf},
    DictWriteWitness, MerklePath,
  },
  credential::CredentialScheme,
  encoding::{e2ee_key_to_limbs, limb_from_be_bytes, signature_bits_le},
  gadgets::{
    encoding::{
      boolean_to_bit, enforce_bit_width, enforce_equal, enforce_not_equal_constant,
      less_than_bits_le, select_num,
    },
    merkle::{hash_dict_leaf, update_roots},
    poseidon::{
      hash_circuit, CRED_KEY_DOMAIN, DID_DOMAIN, HISTORY_EXTEND_DOMAIN, ISSUER_DOMAIN, WRITE_DOMAIN,
    },
  },
  types::{CredentialSalt, E2eeKey, SignatureBytes},
};

use super::state::STATE_ARITY;

/// Width of the version and entry counters.
const COUNTER_BITS: usize = 64;
/// Width of each limb of an opaque value.
const VALUE_LIMB_BITS: usize = 128;

/// Private inputs for one write.
#[derive(Clone, Debug)]
pub struct WriteWitness<C: CredentialScheme> {
  /// Credential carrying the identifier and the credential key, endorsed only for a first write.
  pub credential: C::Credential,
  /// Secret salt opening the pinned credential-key commitment.
  pub credential_salt: CredentialSalt,
  /// Configured issuer key, whose commitment the state carries.
  pub issuer_x: Fp,
  pub issuer_y: Fp,
  /// Two-stage dictionary transition.
  pub write: DictWriteWitness,
  /// Value installed by this write.
  pub new_value: E2eeKey,
  /// Holder signature over the write digest, under the credential key.
  pub holder_signature: SignatureBytes,
  /// Whether this write's resulting commitment is published as a checkpoint.
  pub publish: bool,
}

/// The fixed-shape Nova step over the suite coordinate field.
#[derive(Clone, Debug)]
pub struct WriteCircuit<C: CredentialScheme> {
  /// Depth of the dictionary tree.
  pub depth: usize,
  /// Private witness for this step.
  pub witness: WriteWitness<C>,
}

/// One dictionary leaf as allocated field elements.
struct AllocatedLeaf {
  key: AllocatedNum<Fp>,
  credential_commitment: AllocatedNum<Fp>,
  value_hi: AllocatedNum<Fp>,
  value_lo: AllocatedNum<Fp>,
  version: AllocatedNum<Fp>,
  next_key: AllocatedNum<Fp>,
}

impl<C: CredentialScheme> StepCircuit<Fp> for WriteCircuit<C> {
  fn arity(&self) -> usize {
    STATE_ARITY
  }

  fn synthesize<CS: ConstraintSystem<Fp>>(
    &self,
    cs: &mut CS,
    z: &[AllocatedNum<Fp>],
  ) -> Result<Vec<AllocatedNum<Fp>>, SynthesisError> {
    // These early returns are prover-side synthesis guards, not constraints: soundness rests on
    // the Merkle root-chaining equalities below, which bind the same witness data.
    if z.len() != STATE_ARITY {
      return Err(unsatisfiable("state has the wrong arity"));
    }
    if self.depth == 0 || !self.depth.is_multiple_of(2) || self.depth > COUNTER_BITS {
      return Err(unsatisfiable("depth is outside the supported index width"));
    }
    let write = &self.witness.write;
    if write.splice_path.siblings.len() != self.depth / 2
      || write.entry_path.siblings.len() != self.depth / 2
      || write.splice_path.index != write.splice_index
      || write.entry_path.index != write.entry_index
    {
      return Err(unsatisfiable(
        "authentication path does not match its position",
      ));
    }
    let (delta, issuer_commitment, root, entry_count, history_hash) =
      (&z[0], &z[1], &z[2], &z[3], &z[4]);

    // The issuer key is a witness, admitted only because the state commits to it.
    let issuer_x = alloc(cs.namespace(|| "issuer x"), self.witness.issuer_x)?;
    let issuer_y = alloc(cs.namespace(|| "issuer y"), self.witness.issuer_y)?;
    let derived_issuer_commitment = hash_circuit(
      cs.namespace(|| "issuer commitment"),
      ISSUER_DOMAIN,
      &[
        Elt::Allocated(issuer_x.clone()),
        Elt::Allocated(issuer_y.clone()),
      ],
    )?;
    enforce_equal(
      cs.namespace(|| "configured issuer matches the state"),
      &derived_issuer_commitment,
      issuer_commitment,
    );

    // The case is decided by the leaf the write opens, before anything reads the credential.
    let empty_leaf = alloc_constant(cs.namespace(|| "empty leaf"), empty_leaf_hash())?;
    let entry_before_hash = alloc(
      cs.namespace(|| "opened leaf"),
      write
        .entry_before
        .map_or_else(empty_leaf_hash, |leaf| leaf.hash()),
    )?;
    let is_first = Boolean::from(alloc_num_equals(
      cs.namespace(|| "opened leaf is unwritten"),
      &entry_before_hash,
      &empty_leaf,
    )?);
    let is_later = is_first.not();

    let claims = C::synthesize(
      cs.namespace(|| "credential"),
      &self.witness.credential,
      &issuer_x,
      &issuer_y,
      &is_first,
    )?;
    let key = hash_circuit(
      cs.namespace(|| "dictionary key"),
      DID_DOMAIN,
      &[
        Elt::Allocated(claims.did_hi.clone()),
        Elt::Allocated(claims.did_lo.clone()),
      ],
    )?;
    enforce_not_equal_constant(
      cs.namespace(|| "key is not the lower bound"),
      &key,
      DictKey::LOW.to_field(),
    )?;
    enforce_not_equal_constant(
      cs.namespace(|| "key is not the upper bound"),
      &key,
      DictKey::HIGH.to_field(),
    )?;
    let salt = alloc(
      cs.namespace(|| "credential salt"),
      limb_from_be_bytes(&self.witness.credential_salt),
    )?;
    enforce_bit_width(cs.namespace(|| "credential salt width"), &salt, 128)?;
    let credential_commitment = hash_circuit(
      cs.namespace(|| "credential key commitment"),
      CRED_KEY_DOMAIN,
      &[
        Elt::Allocated(claims.credential_key_x.clone()),
        Elt::Allocated(claims.credential_key_y.clone()),
        Elt::Allocated(salt),
      ],
    )?;

    // Stage one: rewrite one successor pointer, which is a no-op for a later write.
    let (splice_bits, _) = alloc_position(
      cs.namespace(|| "splice position"),
      write.splice_index,
      self.depth,
    )?;
    let splice = alloc_leaf(cs.namespace(|| "spliced leaf"), &write.splice_before)?;
    let spliced_next = select_num(
      cs.namespace(|| "spliced successor"),
      &is_first,
      &key,
      &splice.next_key,
    )?;
    let splice_before_hash = hash_dict_leaf(
      cs.namespace(|| "spliced leaf before hash"),
      &splice.key,
      &splice.credential_commitment,
      &splice.value_hi,
      &splice.value_lo,
      &splice.version,
      &splice.next_key,
    )?;
    let splice_after_hash = hash_dict_leaf(
      cs.namespace(|| "spliced leaf after hash"),
      &splice.key,
      &splice.credential_commitment,
      &splice.value_hi,
      &splice.value_lo,
      &splice.version,
      &spliced_next,
    )?;
    let splice_siblings = alloc_siblings(cs.namespace(|| "splice path"), &write.splice_path)?;
    let (root_before, root_between) = update_roots(
      cs.namespace(|| "splice transition"),
      &splice_before_hash,
      &splice_after_hash,
      &splice_siblings,
      &splice_bits,
    )?;
    enforce_equal(
      cs.namespace(|| "splice starts at the current commitment"),
      &root_before,
      root,
    );

    // The spliced range is the proof that a first write's key is absent.
    let key_bits = key.to_bits_le_strict(cs.namespace(|| "key bits"))?;
    let splice_key_bits = splice
      .key
      .to_bits_le_strict(cs.namespace(|| "predecessor key bits"))?;
    let splice_next_bits = splice
      .next_key
      .to_bits_le_strict(cs.namespace(|| "old successor bits"))?;
    enforce_strict_order_if(
      cs.namespace(|| "predecessor precedes the key"),
      &is_first,
      &splice_key_bits,
      &key_bits,
    )?;
    enforce_strict_order_if(
      cs.namespace(|| "key precedes the old successor"),
      &is_first,
      &key_bits,
      &splice_next_bits,
    )?;

    // Stage two: replace the entry's own leaf.
    let (entry_bits, entry_index) = alloc_position(
      cs.namespace(|| "entry position"),
      write.entry_index,
      self.depth,
    )?;
    let entry = alloc_leaf(
      cs.namespace(|| "entry leaf"),
      &write.entry_before.unwrap_or(BLANK_LEAF),
    )?;
    let entry_occupied_hash = hash_dict_leaf(
      cs.namespace(|| "entry leaf before"),
      &entry.key,
      &entry.credential_commitment,
      &entry.value_hi,
      &entry.value_lo,
      &entry.version,
      &entry.next_key,
    )?;
    enforce_conditional_equal(
      cs.namespace(|| "a later write opens its own leaf"),
      &is_later,
      &entry_before_hash,
      &entry_occupied_hash,
    );
    enforce_conditional_equal(
      cs.namespace(|| "a later write opens this key"),
      &is_later,
      &entry.key,
      &key,
    );
    enforce_conditional_equal(
      cs.namespace(|| "a later write is authorized by the pinned key"),
      &is_later,
      &entry.credential_commitment,
      &credential_commitment,
    );

    enforce_bit_width(
      cs.namespace(|| "opened version"),
      &entry.version,
      COUNTER_BITS,
    )?;
    let successor = add_bit(
      cs.namespace(|| "version successor"),
      &entry.version,
      &Boolean::constant(true),
    )?;
    let one = alloc_constant(cs.namespace(|| "one"), Fp::ONE)?;
    let version = select_num(
      cs.namespace(|| "installed version"),
      &is_first,
      &one,
      &successor,
    )?;
    let next_key = select_num(
      cs.namespace(|| "installed successor"),
      &is_first,
      &splice.next_key,
      &entry.next_key,
    )?;

    let [value_hi_value, value_lo_value] = e2ee_key_to_limbs(self.witness.new_value);
    let value_hi = alloc(cs.namespace(|| "value high limb"), value_hi_value)?;
    let value_lo = alloc(cs.namespace(|| "value low limb"), value_lo_value)?;
    enforce_bit_width(
      cs.namespace(|| "value high limb width"),
      &value_hi,
      VALUE_LIMB_BITS,
    )?;
    enforce_bit_width(
      cs.namespace(|| "value low limb width"),
      &value_lo,
      VALUE_LIMB_BITS,
    )?;
    let entry_after_hash = hash_dict_leaf(
      cs.namespace(|| "entry leaf after"),
      &key,
      &credential_commitment,
      &value_hi,
      &value_lo,
      &version,
      &next_key,
    )?;

    let entry_siblings = alloc_siblings(cs.namespace(|| "entry path"), &write.entry_path)?;
    let (entry_root_before, new_root) = update_roots(
      cs.namespace(|| "entry transition"),
      &entry_before_hash,
      &entry_after_hash,
      &entry_siblings,
      &entry_bits,
    )?;
    enforce_equal(
      cs.namespace(|| "the two stages chain"),
      &entry_root_before,
      &root_between,
    );

    // A first write occupies the position after the last one, which is the capacity check: a
    // position outside the tree has no `depth`-bit decomposition.
    enforce_bit_width(cs.namespace(|| "entry count"), entry_count, COUNTER_BITS)?;
    let next_entry_count = add_bit(
      cs.namespace(|| "entry count transition"),
      entry_count,
      &is_first,
    )?;
    cs.enforce(
      || "a first write occupies the next position",
      |_| is_first.lc(CS::one(), Fp::ONE),
      |lc| lc + entry_index.get_variable() - entry_count.get_variable() - CS::one(),
      |lc| lc,
    );

    // The holder's signature authorizes this write and no other; the digest carries the raw
    // identifier limbs, not the derived dictionary key.
    let digest = hash_circuit(
      cs.namespace(|| "write digest"),
      WRITE_DOMAIN,
      &[
        Elt::Allocated(delta.clone()),
        Elt::Allocated(claims.did_hi),
        Elt::Allocated(claims.did_lo),
        Elt::Allocated(credential_commitment),
        Elt::Allocated(value_hi),
        Elt::Allocated(value_lo),
        Elt::Allocated(version),
      ],
    )?;
    let digest_bits = digest
      .to_bits_le_strict(cs.namespace(|| "write digest bits"))?
      .iter()
      .enumerate()
      .map(|(i, bit)| boolean_to_bit(cs.namespace(|| format!("digest bit {i}")), bit))
      .collect::<Result<Vec<_>, _>>()?;
    let [r_bits, s_bits] = signature_bits_le(
      cs.namespace(|| "holder signature scalars"),
      &self.witness.holder_signature,
    )?;
    verify_signature::<JerryEngine, _>(
      cs.namespace(|| "holder signature"),
      &claims.credential_key_x,
      &claims.credential_key_y,
      &r_bits,
      &s_bits,
      &digest_bits,
    )?;

    // The publication bit is fixed by the witness and selects the history transition: an
    // unpublished write preserves the commitment, a published one extends it with the new root.
    let publish = Boolean::from(AllocatedBit::alloc(
      cs.namespace(|| "publication bit"),
      Some(self.witness.publish),
    )?);
    let extended_history = hash_circuit(
      cs.namespace(|| "history extension"),
      HISTORY_EXTEND_DOMAIN,
      &[
        Elt::Allocated(new_root.clone()),
        Elt::Allocated(history_hash.clone()),
      ],
    )?;
    let new_history = select_num(
      cs.namespace(|| "history transition"),
      &publish,
      &extended_history,
      history_hash,
    )?;

    Ok(vec![
      delta.clone(),
      issuer_commitment.clone(),
      new_root,
      next_entry_count,
      new_history,
    ])
  }
}

/// Placeholder entry leaf for a first write; every constraint reading it is gated on `is_later`.
const BLANK_LEAF: DictLeaf = DictLeaf {
  key: DictKey::LOW,
  credential_commitment: Fp::ZERO,
  value_hi: Fp::ZERO,
  value_lo: Fp::ZERO,
  version: 0,
  next_key: DictKey::LOW,
};

fn unsatisfiable(message: &str) -> SynthesisError {
  SynthesisError::Unsatisfiable(message.to_owned())
}

fn alloc<CS: ConstraintSystem<Fp>>(cs: CS, value: Fp) -> Result<AllocatedNum<Fp>, SynthesisError> {
  AllocatedNum::alloc(cs, || Ok(value))
}

fn alloc_constant<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  value: Fp,
) -> Result<AllocatedNum<Fp>, SynthesisError> {
  let allocated = alloc(cs.namespace(|| "value"), value)?;
  cs.enforce(
    || "constant",
    |lc| lc + allocated.get_variable() - (value, CS::one()),
    |lc| lc + CS::one(),
    |lc| lc,
  );
  Ok(allocated)
}

/// Adds a bit to a counter and reproves the counter's width, so a wrap is unsatisfiable.
fn add_bit<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  value: &AllocatedNum<Fp>,
  addend: &Boolean,
) -> Result<AllocatedNum<Fp>, SynthesisError> {
  let next = AllocatedNum::alloc(cs.namespace(|| "sum"), || {
    let value = value.get_value().ok_or(SynthesisError::AssignmentMissing)?;
    let addend = addend
      .get_value()
      .ok_or(SynthesisError::AssignmentMissing)?;
    Ok(value + if addend { Fp::ONE } else { Fp::ZERO })
  })?;
  cs.enforce(
    || "sum = value + addend",
    |_| addend.lc(CS::one(), Fp::ONE),
    |lc| lc + CS::one(),
    |lc| lc + next.get_variable() - value.get_variable(),
  );
  enforce_bit_width(cs.namespace(|| "sum width"), &next, COUNTER_BITS)?;
  Ok(next)
}

/// Allocates a tree position as exactly `depth` bits and their packed value; the decomposition
/// doubles as the capacity check.
fn alloc_position<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  index: usize,
  depth: usize,
) -> Result<(Vec<Boolean>, AllocatedNum<Fp>), SynthesisError> {
  let index = u64::try_from(index).map_err(|_| unsatisfiable("position does not fit in a u64"))?;
  if depth < COUNTER_BITS && index >= 1u64 << depth {
    return Err(unsatisfiable("position exceeds the configured capacity"));
  }
  let bits = (0..depth)
    .map(|level| {
      AllocatedBit::alloc(
        cs.namespace(|| format!("bit {level}")),
        Some(((index >> level) & 1) == 1),
      )
    })
    .collect::<Result<Vec<_>, _>>()?;
  let packed = le_bits_to_num(cs.namespace(|| "pack"), &bits)?;
  Ok((bits.into_iter().map(Boolean::from).collect(), packed))
}

fn alloc_siblings<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  path: &MerklePath,
) -> Result<Vec<[AllocatedNum<Fp>; 3]>, SynthesisError> {
  path
    .siblings
    .iter()
    .enumerate()
    .map(|(level, siblings)| {
      let mut allocated = Vec::with_capacity(3);
      for (slot, sibling) in siblings.iter().enumerate() {
        allocated.push(alloc(
          cs.namespace(|| format!("sibling {level} {slot}")),
          *sibling,
        )?);
      }
      Ok(
        <[AllocatedNum<Fp>; 3]>::try_from(allocated)
          .expect("exactly three siblings were allocated"),
      )
    })
    .collect()
}

fn alloc_leaf<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  leaf: &DictLeaf,
) -> Result<AllocatedLeaf, SynthesisError> {
  Ok(AllocatedLeaf {
    key: alloc(cs.namespace(|| "key"), leaf.key.to_field())?,
    credential_commitment: alloc(
      cs.namespace(|| "credential commitment"),
      leaf.credential_commitment,
    )?,
    value_hi: alloc(cs.namespace(|| "value high limb"), leaf.value_hi)?,
    value_lo: alloc(cs.namespace(|| "value low limb"), leaf.value_lo)?,
    version: alloc(cs.namespace(|| "version"), Fp::from(leaf.version))?,
    next_key: alloc(cs.namespace(|| "successor"), leaf.next_key.to_field())?,
  })
}

fn enforce_conditional_equal<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  condition: &Boolean,
  left: &AllocatedNum<Fp>,
  right: &AllocatedNum<Fp>,
) {
  cs.enforce(
    || "condition implies equality",
    |_| condition.lc(CS::one(), Fp::ONE),
    |lc| lc + left.get_variable() - right.get_variable(),
    |lc| lc,
  );
}

/// Enforces `left < right` as unsigned integers wherever `condition` holds.
fn enforce_strict_order_if<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  condition: &Boolean,
  left_bits: &[Boolean],
  right_bits: &[Boolean],
) -> Result<(), SynthesisError> {
  let less = less_than_bits_le(cs.namespace(|| "less than"), left_bits, right_bits)?;
  cs.enforce(
    || "condition implies strict order",
    |_| condition.lc(CS::one(), Fp::ONE),
    |_| less.not().lc(CS::one(), Fp::ONE),
    |lc| lc,
  );
  Ok(())
}

#[cfg(test)]
mod tests;
