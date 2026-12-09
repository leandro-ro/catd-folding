//! Indexed dictionary commitment backed by a sparse Merkle tree and sorted linked list.

use std::{cmp::Ordering, collections::BTreeMap};

use super::super::profile::{Fp, MAX_KEY};
use ff::Field;
use serde::{Deserialize, Serialize};

use super::super::{
  encoding::e2ee_key_to_limbs,
  gadgets::poseidon::{hash_leaf_native, hash_native, DICT_EMPTY_DOMAIN},
  types::E2eeKey,
};

use super::sparse::{MerklePath, SparseMerkleError, SparseMerkleTree};

const LIMBS: usize = Fp::NUM_LIMBS;

/// Physical position of the sentinel leaf.
pub const SENTINEL_INDEX: usize = 0;

/// A dictionary key: a canonical base-field element carrying the total order the list follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "[u64; LIMBS]")]
pub struct DictKey([u64; LIMBS]);

impl DictKey {
  /// The reserved lower bound, zero, held by the sentinel.
  pub const LOW: Self = Self([0; LIMBS]);
  /// The reserved upper bound, `p - 1`, which no leaf holds and every list ends at.
  pub const HIGH: Self = Self(MAX_KEY);

  /// Constructs a small canonical key.
  pub const fn from_u64(value: u64) -> Self {
    let mut limbs = [0; LIMBS];
    limbs[0] = value;
    Self(limbs)
  }

  /// Parses little-endian limbs, rejecting integers outside the base field.
  pub fn from_limbs(limbs: [u64; LIMBS]) -> Option<Self> {
    let key = Self(limbs);
    (key <= Self::HIGH).then_some(key)
  }

  /// Converts a canonical base-field element into its ordered integer key.
  pub fn from_field(value: Fp) -> Self {
    use ff::PrimeField;
    let bytes = value.to_repr();
    let mut limbs = [0u64; LIMBS];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_ref().chunks_exact(8)) {
      *limb = u64::from_le_bytes(chunk.try_into().expect("field limb width"));
    }
    Self(limbs)
  }

  /// Returns whether this key is one of the two reserved bounds.
  pub fn is_reserved(self) -> bool {
    self == Self::LOW || self == Self::HIGH
  }

  /// Encodes the canonical integer as a base-field element.
  pub fn to_field(self) -> Fp {
    Fp::from_raw(self.0)
  }
}

impl TryFrom<[u64; LIMBS]> for DictKey {
  type Error = &'static str;

  fn try_from(limbs: [u64; LIMBS]) -> Result<Self, Self::Error> {
    Self::from_limbs(limbs).ok_or("dictionary key is not a canonical base-field integer")
  }
}

impl Ord for DictKey {
  fn cmp(&self, other: &Self) -> Ordering {
    self.0.iter().rev().cmp(other.0.iter().rev())
  }
}

impl PartialOrd for DictKey {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

/// One occupied dictionary leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictLeaf {
  /// Ordered dictionary key.
  pub key: DictKey,
  /// Commitment to the credential key entitled to authorize writes to this key.
  pub credential_commitment: Fp,
  /// High 128-bit limb of the current opaque value.
  pub value_hi: Fp,
  /// Low 128-bit limb of the current opaque value.
  pub value_lo: Fp,
  /// Number of writes this entry has received.
  pub version: u64,
  /// Key of the next occupied leaf in sorted order.
  pub next_key: DictKey,
}

impl DictLeaf {
  /// Returns the typed Poseidon commitment to this leaf.
  pub fn hash(&self) -> Fp {
    hash_leaf_native(&[
      self.key.to_field(),
      self.credential_commitment,
      self.value_hi,
      self.value_lo,
      Fp::from(self.version),
      self.next_key.to_field(),
    ])
  }
}

/// Returns the typed commitment to an unwritten key, distinct from every occupied leaf.
pub fn empty_leaf_hash() -> Fp {
  hash_native::<Fp>(DICT_EMPTY_DOMAIN, &[])
}

/// Errors raised by dictionary operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DictError {
  /// A write named one of the two reserved bounds.
  ReservedKey,
  /// The requested key has no entry.
  KeyNotFound,
  /// The key already has an entry, so absence cannot be proven for it.
  KeyPresent,
  /// The presented credential key is not the one the entry pinned.
  CredentialMismatch,
  /// The tree has no free position left.
  CapacityExhausted,
  /// The configured depth is not an even number of index bits holding the sentinel.
  UnsupportedDepth,
  /// The version counter cannot be incremented.
  CounterExhausted,
  /// An underlying sparse-tree operation failed.
  Sparse(SparseMerkleError),
}

impl From<SparseMerkleError> for DictError {
  fn from(error: SparseMerkleError) -> Self {
    Self::Sparse(error)
  }
}

/// Opening of an occupied key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictMembershipWitness {
  /// Physical position, independent of sorted-key order.
  pub index: usize,
  /// Occupied leaf contents.
  pub leaf: DictLeaf,
  /// Leaf-to-root authentication path.
  pub path: MerklePath,
}

impl DictMembershipWitness {
  /// Verifies this witness against a dictionary commitment.
  pub fn verify(&self, root: Fp, depth: usize) -> bool {
    self.path.index == self.index && self.path.verify(root, self.leaf.hash(), depth)
  }
}

/// Opening of an absent key through the leaf whose successor range contains it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictAbsenceWitness {
  /// Absent queried key.
  pub query: DictKey,
  /// Physical position of its sorted predecessor.
  pub predecessor_index: usize,
  /// Authenticated predecessor whose successor pointer bounds the query.
  pub predecessor: DictLeaf,
  /// Leaf-to-root path for the predecessor.
  pub path: MerklePath,
}

impl DictAbsenceWitness {
  /// Checks the strict range and authenticates the predecessor leaf.
  pub fn verify(&self, root: Fp, depth: usize) -> bool {
    self.predecessor.key < self.query
      && self.query < self.predecessor.next_key
      && self.path.index == self.predecessor_index
      && self.path.verify(root, self.predecessor.hash(), depth)
  }
}

/// Witness for one write, exactly what the step circuit consumes: stage one rewrites a successor
/// pointer (a no-op for a later write), stage two replaces the entry's own leaf. Everything else
/// (the case bit, the key, the new leaves, the three roots) the circuit derives itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictWriteWitness {
  /// Position rewritten by stage one.
  pub splice_index: usize,
  /// Stage-one leaf before its successor pointer changed.
  pub splice_before: DictLeaf,
  /// Stage-one authentication path, taken in the pre-write tree.
  pub splice_path: MerklePath,
  /// Position rewritten by stage two.
  pub entry_index: usize,
  /// Stage-two leaf before the write, absent for a first write.
  pub entry_before: Option<DictLeaf>,
  /// Stage-two authentication path, taken after stage one.
  pub entry_path: MerklePath,
}

/// The indexed dictionary: a sparse Merkle tree over sorted, linked, sequentially placed leaves.
#[derive(Clone, Debug)]
pub struct DictTree {
  tree: SparseMerkleTree,
  leaves: Vec<DictLeaf>,
  positions: BTreeMap<DictKey, usize>,
}

impl DictTree {
  /// Creates a dictionary holding only the sentinel, the commitment pinned as genesis; `depth`
  /// counts index bits and must be even, so capacity is `2^depth - 1` identifiers.
  pub fn new(depth: usize) -> Result<Self, DictError> {
    if depth < 2 || !depth.is_multiple_of(2) || depth > usize::BITS as usize {
      return Err(DictError::UnsupportedDepth);
    }
    let mut tree = SparseMerkleTree::new(depth, empty_leaf_hash());
    let sentinel = DictLeaf {
      key: DictKey::LOW,
      credential_commitment: Fp::ZERO,
      value_hi: Fp::ZERO,
      value_lo: Fp::ZERO,
      version: 0,
      next_key: DictKey::HIGH,
    };
    tree.update(SENTINEL_INDEX, sentinel.hash())?;
    Ok(Self {
      tree,
      leaves: vec![sentinel],
      positions: BTreeMap::from([(DictKey::LOW, SENTINEL_INDEX)]),
    })
  }

  /// The current dictionary commitment.
  pub fn root(&self) -> Fp {
    self.tree.root()
  }

  /// The configured path depth.
  pub fn depth(&self) -> usize {
    self.tree.depth()
  }

  /// The number of written keys, excluding the sentinel.
  pub fn entry_count(&self) -> u64 {
    (self.leaves.len() - 1) as u64
  }

  /// The leaf holding `key`, if it has one.
  pub fn entry(&self, key: DictKey) -> Option<DictLeaf> {
    self
      .positions
      .get(&key)
      .filter(|_| !key.is_reserved())
      .map(|index| self.leaves[*index])
  }

  /// Produces an opening for an occupied key.
  pub fn membership(&self, key: DictKey) -> Result<DictMembershipWitness, DictError> {
    let index = *self
      .positions
      .get(&key)
      .filter(|_| !key.is_reserved())
      .ok_or(DictError::KeyNotFound)?;
    Ok(DictMembershipWitness {
      index,
      leaf: self.leaves[index],
      path: self.tree.path(index)?,
    })
  }

  /// Produces a predecessor-range opening for an absent key.
  pub fn absence(&self, key: DictKey) -> Result<DictAbsenceWitness, DictError> {
    if key.is_reserved() {
      return Err(DictError::ReservedKey);
    }
    if self.positions.contains_key(&key) {
      return Err(DictError::KeyPresent);
    }
    let predecessor_index = self.predecessor_index(key);
    Ok(DictAbsenceWitness {
      query: key,
      predecessor_index,
      predecessor: self.leaves[predecessor_index],
      path: self.tree.path(predecessor_index)?,
    })
  }

  /// Writes `value` under `key`, inserting the entry if the key has none; a later write must
  /// present the pinned credential-key commitment.
  pub fn write(
    &mut self,
    key: DictKey,
    credential_commitment: Fp,
    value: E2eeKey,
  ) -> Result<DictWriteWitness, DictError> {
    if key.is_reserved() {
      return Err(DictError::ReservedKey);
    }
    let [value_hi, value_lo] = e2ee_key_to_limbs(value);

    match self.positions.get(&key).copied() {
      Some(entry_index) => {
        let entry_before = self.leaves[entry_index];
        if entry_before.credential_commitment != credential_commitment {
          return Err(DictError::CredentialMismatch);
        }
        let version = entry_before
          .version
          .checked_add(1)
          .ok_or(DictError::CounterExhausted)?;
        let entry_after = DictLeaf {
          value_hi,
          value_lo,
          version,
          ..entry_before
        };
        // Stage one writes the entry's own leaf back unchanged, so the commitment does not move.
        let splice_path = self.tree.path(entry_index)?;
        let entry_path = splice_path.clone();
        self.tree.update(entry_index, entry_after.hash())?;
        self.leaves[entry_index] = entry_after;
        Ok(DictWriteWitness {
          splice_index: entry_index,
          splice_before: entry_before,
          splice_path,
          entry_index,
          entry_before: Some(entry_before),
          entry_path,
        })
      }
      None => {
        let entry_index = self.leaves.len();
        self
          .tree
          .leaf(entry_index)
          .map_err(|_| DictError::CapacityExhausted)?;

        let splice_index = self.predecessor_index(key);
        let splice_before = self.leaves[splice_index];
        let splice_after = DictLeaf {
          next_key: key,
          ..splice_before
        };
        let entry_after = DictLeaf {
          key,
          credential_commitment,
          value_hi,
          value_lo,
          version: 1,
          next_key: splice_before.next_key,
        };

        let splice_path = self.tree.path(splice_index)?;
        self.tree.update(splice_index, splice_after.hash())?;
        let entry_path = self.tree.path(entry_index)?;
        self.tree.update(entry_index, entry_after.hash())?;
        self.leaves[splice_index] = splice_after;
        self.leaves.push(entry_after);
        self.positions.insert(key, entry_index);

        Ok(DictWriteWitness {
          splice_index,
          splice_before,
          splice_path,
          entry_index,
          entry_before: None,
          entry_path,
        })
      }
    }
  }

  fn predecessor_index(&self, key: DictKey) -> usize {
    let (_, index) = self
      .positions
      .range(..key)
      .next_back()
      .expect("the sentinel precedes every non-reserved key");
    *index
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const DEPTH: usize = 4;

  fn commitment(value: u64) -> Fp {
    Fp::from(value)
  }

  /// The sentinel bounds are `0` and `p - 1`, and a key outside the field is rejected — also at
  /// deserialization, where a noncanonical `next_key` could alias an in-range hash.
  #[test]
  fn keys_are_canonical_field_elements() {
    assert_eq!(DictKey::LOW.to_field(), Fp::ZERO);
    assert_eq!(DictKey::HIGH.to_field(), -Fp::ONE);
    let mut modulus = MAX_KEY;
    modulus[0] += 1;
    for limbs in [modulus, [u64::MAX; LIMBS]] {
      assert!(DictKey::from_limbs(limbs).is_none());
      let bytes = bincode::serde::encode_to_vec(limbs, bincode::config::legacy()).unwrap();
      assert!(
        bincode::serde::decode_from_slice::<DictKey, _>(&bytes, bincode::config::legacy()).is_err()
      );
    }
  }

  #[test]
  fn first_write_splices_and_occupies_the_next_position() {
    let mut tree = DictTree::new(DEPTH).unwrap();
    let witness = tree
      .write(DictKey::from_u64(20), commitment(7), E2eeKey([1; 32]))
      .unwrap();
    assert_eq!((witness.splice_index, witness.entry_index), (0, 1));
    assert!(witness.entry_before.is_none());
    assert_eq!(witness.splice_before.key, DictKey::LOW);
    let entry = tree.entry(DictKey::from_u64(20)).unwrap();
    assert_eq!((entry.version, entry.next_key), (1, DictKey::HIGH));

    let second = tree
      .write(DictKey::from_u64(10), commitment(8), E2eeKey([2; 32]))
      .unwrap();
    assert_eq!((second.splice_index, second.entry_index), (0, 2));
    let entry = tree.entry(DictKey::from_u64(10)).unwrap();
    assert_eq!(entry.next_key, DictKey::from_u64(20));
    assert_eq!(tree.entry_count(), 2);
  }

  #[test]
  fn a_later_write_replaces_its_leaf_under_the_pinned_key() {
    let mut tree = DictTree::new(DEPTH).unwrap();
    let key = DictKey::from_u64(20);
    tree.write(key, commitment(7), E2eeKey([1; 32])).unwrap();
    let before = tree.entry(key).unwrap();

    // Both stages touch the entry's own leaf; the first one is a no-op.
    let witness = tree.write(key, commitment(7), E2eeKey([2; 32])).unwrap();
    assert_eq!(witness.splice_index, witness.entry_index);
    assert_eq!(witness.splice_before, before);
    assert_eq!(witness.entry_before, Some(before));
    assert_eq!(tree.entry(key).unwrap().version, 2);
    assert_eq!(tree.entry_count(), 1);

    assert_eq!(
      tree.write(key, commitment(8), E2eeKey([3; 32])),
      Err(DictError::CredentialMismatch)
    );
  }

  #[test]
  fn openings_prove_presence_and_absence() {
    let mut tree = DictTree::new(DEPTH).unwrap();
    tree
      .write(DictKey::from_u64(10), commitment(7), E2eeKey([1; 32]))
      .unwrap();
    tree
      .write(DictKey::from_u64(30), commitment(8), E2eeKey([2; 32]))
      .unwrap();

    let present = tree.membership(DictKey::from_u64(10)).unwrap();
    assert!(present.verify(tree.root(), DEPTH));
    let absent = tree.absence(DictKey::from_u64(20)).unwrap();
    assert_eq!(absent.predecessor.key, DictKey::from_u64(10));
    assert_eq!(absent.predecessor.next_key, DictKey::from_u64(30));
    assert!(absent.verify(tree.root(), DEPTH));
    assert!(!absent.verify(tree.root() + Fp::ONE, DEPTH));
    assert_eq!(
      tree.absence(DictKey::from_u64(10)),
      Err(DictError::KeyPresent)
    );
  }

  /// The reserved bounds hold no entry and prove no absence; capacity is `2^depth - 1`.
  #[test]
  fn bounds_and_capacity() {
    let mut tree = DictTree::new(2).unwrap();
    for reserved in [DictKey::LOW, DictKey::HIGH] {
      assert_eq!(
        tree.write(reserved, commitment(7), E2eeKey([1; 32])),
        Err(DictError::ReservedKey)
      );
      assert_eq!(tree.membership(reserved), Err(DictError::KeyNotFound));
      assert_eq!(tree.absence(reserved), Err(DictError::ReservedKey));
    }
    for index in 1..4u64 {
      tree
        .write(
          DictKey::from_u64(index * 10),
          commitment(7),
          E2eeKey([1; 32]),
        )
        .unwrap();
    }
    assert_eq!(
      tree.write(DictKey::from_u64(99), commitment(7), E2eeKey([1; 32])),
      Err(DictError::CapacityExhausted)
    );
  }
}
