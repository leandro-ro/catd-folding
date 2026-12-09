//! Sparse 4-ary Merkle storage and authentication paths; `depth` is the number of index bits.

use std::collections::HashMap;

use super::super::profile::Fp;
use serde::{Deserialize, Serialize};

use super::super::gadgets::poseidon::hash_node_native;

/// Errors raised by sparse-tree operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SparseMerkleError {
  /// The requested leaf index is outside the configured tree depth.
  IndexOutOfRange,
}

/// Returns a node's three siblings for one 4-ary level, ordered as the circuit consumes them:
/// the sibling within the node's pair, then the other pair's two nodes in slot order.
fn sibling_positions(position: usize) -> [usize; 3] {
  let base = position & !3;
  let other = base + ((position & 2) ^ 2);
  [position ^ 1, other, other + 1]
}

/// An authentication path whose per-level sibling triples are ordered leaf-to-root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePath {
  /// Physical leaf position authenticated by this path.
  pub index: usize,
  /// Per 4-ary level: `[pair sibling, other pair low, other pair high]`, leaf-to-root.
  pub siblings: Vec<[Fp; 3]>,
}

impl MerklePath {
  /// Recomputes a root from `leaf`, preserving slot order at every level.
  pub fn root(&self, leaf: Fp) -> Fp {
    self
      .siblings
      .iter()
      .enumerate()
      .fold(leaf, |node, (level, [adjacent, other_lo, other_hi])| {
        let slot = (self.index >> (2 * level)) & 3;
        let pair = if slot & 1 == 0 {
          [node, *adjacent]
        } else {
          [*adjacent, node]
        };
        hash_node_native(if slot & 2 == 0 {
          [pair[0], pair[1], *other_lo, *other_hi]
        } else {
          [*other_lo, *other_hi, pair[0], pair[1]]
        })
      })
  }

  /// Returns whether this path authenticates `leaf` under `root` at `depth` index bits.
  pub fn verify(&self, root: Fp, leaf: Fp, depth: usize) -> bool {
    depth <= usize::BITS as usize
      && depth.is_multiple_of(2)
      && self.siblings.len() == depth / 2
      && (depth == usize::BITS as usize || self.index < (1usize << depth))
      && self.root(leaf) == root
  }
}

/// A sparse 4-ary Merkle tree storing only nodes that differ from level defaults.
#[derive(Clone, Debug)]
pub struct SparseMerkleTree {
  depth: usize,
  defaults: Vec<Fp>,
  nodes: HashMap<(usize, usize), Fp>,
}

impl SparseMerkleTree {
  /// Creates a tree of `2^depth` leaves with the supplied default leaf hash; `depth` must be even.
  pub fn new(depth: usize, default_leaf: Fp) -> Self {
    assert!(
      depth.is_multiple_of(2) && depth <= usize::BITS as usize,
      "depth must be an even number of index bits within the host index width"
    );
    let levels = depth / 2;
    let mut defaults = Vec::with_capacity(levels + 1);
    defaults.push(default_leaf);
    for level in 0..levels {
      let default = defaults[level];
      defaults.push(hash_node_native([default; 4]));
    }
    Self {
      depth,
      defaults,
      nodes: HashMap::new(),
    }
  }

  /// The configured index-bit depth.
  pub fn depth(&self) -> usize {
    self.depth
  }

  /// The current root.
  pub fn root(&self) -> Fp {
    self.node(0, self.depth / 2)
  }

  /// The current hash at a physical leaf position.
  pub fn leaf(&self, index: usize) -> Result<Fp, SparseMerkleError> {
    self.check_index(index)?;
    Ok(self.node(index, 0))
  }

  /// Produces a leaf-to-root authentication path for a physical position.
  pub fn path(&self, index: usize) -> Result<MerklePath, SparseMerkleError> {
    self.check_index(index)?;
    let siblings = (0..self.depth / 2)
      .map(|level| {
        sibling_positions(index >> (2 * level)).map(|position| self.node(position, level))
      })
      .collect();
    Ok(MerklePath { index, siblings })
  }

  /// Replaces one leaf and rehashes its path to the root.
  pub fn update(&mut self, index: usize, new_leaf: Fp) -> Result<Fp, SparseMerkleError> {
    self.check_index(index)?;
    self.store(index, 0, new_leaf);
    let mut node = new_leaf;
    for level in 0..self.depth / 2 {
      let position = index >> (2 * level);
      let base = position & !3;
      let mut children = [self.defaults[level]; 4];
      for (slot, child) in children.iter_mut().enumerate() {
        *child = if base + slot == position {
          node
        } else {
          self.node(base + slot, level)
        };
      }
      node = hash_node_native(children);
      self.store(position >> 2, level + 1, node);
    }
    Ok(self.root())
  }

  fn check_index(&self, index: usize) -> Result<(), SparseMerkleError> {
    if self.depth < usize::BITS as usize && index >= (1usize << self.depth) {
      Err(SparseMerkleError::IndexOutOfRange)
    } else {
      Ok(())
    }
  }

  fn node(&self, position: usize, level: usize) -> Fp {
    self
      .nodes
      .get(&(level, position))
      .copied()
      .unwrap_or(self.defaults[level])
  }

  fn store(&mut self, position: usize, level: usize, value: Fp) {
    if value == self.defaults[level] {
      self.nodes.remove(&(level, position));
    } else {
      self.nodes.insert((level, position), value);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::super::super::gadgets::poseidon::{hash_leaf_native, hash_native, DICT_EMPTY_DOMAIN};
  use super::*;

  /// A path authenticates the leaf at its index under a root; an update rehashes it, and depth is
  /// part of the check — bits above the depth must not alias.
  #[test]
  fn paths_authenticate_leaves_under_the_root() {
    let empty = hash_native::<Fp>(DICT_EMPTY_DOMAIN, &[]);
    let mut tree = SparseMerkleTree::new(4, empty);
    let leaf = hash_leaf_native(&[Fp::from(42); 6]);
    let path = tree.path(6).unwrap();
    assert_eq!(path.siblings[0], [empty; 3]);
    assert!(path.verify(tree.root(), empty, 4));

    let root = tree.update(6, leaf).unwrap();
    assert_eq!(root, tree.root());
    assert!(path.verify(root, leaf, 4));
    assert!(!tree.path(5).unwrap().verify(root, leaf, 4));
    assert!(!path.verify(root, leaf, 6));

    let mut aliased = path.clone();
    aliased.index |= 1 << 4;
    assert_eq!(aliased.root(leaf), tree.root());
    assert!(!aliased.verify(tree.root(), leaf, 4));

    let mut truncated = path.clone();
    truncated.siblings.pop();
    assert!(!truncated.verify(tree.root(), leaf, 4));
  }

  #[test]
  fn every_slot_hashes_children_in_slot_order() {
    let leaves: Vec<Fp> = (1..=4)
      .map(|i| hash_leaf_native(&[Fp::from(i); 6]))
      .collect();
    let mut tree = SparseMerkleTree::new(2, Fp::from(0));
    for (index, leaf) in leaves.iter().enumerate() {
      tree.update(index, *leaf).unwrap();
    }
    let expected = super::super::super::gadgets::poseidon::hash_node_native([
      leaves[0], leaves[1], leaves[2], leaves[3],
    ]);
    assert_eq!(tree.root(), expected);
    for (index, leaf) in leaves.iter().enumerate() {
      assert!(tree.path(index).unwrap().verify(expected, *leaf, 2));
    }
  }

  #[test]
  fn positions_outside_the_tree_are_rejected() {
    let mut tree = SparseMerkleTree::new(2, Fp::from(1));
    assert_eq!(tree.leaf(4), Err(SparseMerkleError::IndexOutOfRange));
    assert_eq!(tree.path(4), Err(SparseMerkleError::IndexOutOfRange));
    assert_eq!(
      tree.update(4, Fp::from(2)),
      Err(SparseMerkleError::IndexOutOfRange)
    );
  }
}
