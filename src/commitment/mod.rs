//! Host-side commitment to the dictionary and the sparse tree it is stored in.

/// Indexed dictionary commitment, its openings, and its write witnesses.
pub mod dict;
/// Sparse 4-ary Merkle storage.
pub mod sparse;

pub use dict::{
  empty_leaf_hash, DictAbsenceWitness, DictError, DictKey, DictLeaf, DictMembershipWitness,
  DictTree, DictWriteWitness,
};
pub use sparse::{MerklePath, SparseMerkleError};
