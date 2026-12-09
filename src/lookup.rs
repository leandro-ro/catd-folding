//! Openings of one identifier against the commitment a verified head fixes.

use super::profile::Fp;
use serde::{Deserialize, Serialize};

use super::{
  commitment::{DictAbsenceWitness, DictKey, DictMembershipWitness},
  encoding::e2ee_key_from_limbs,
  hash::dict_key,
  types::{AuthDictError, Did, E2eeKey},
};

/// An opening for either a written or an unwritten identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupProof {
  /// The identifier's own leaf.
  Present(DictMembershipWitness),
  /// The leaf whose successor range contains the identifier's key.
  Absent(DictAbsenceWitness),
}

/// The verified result of a lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupResult {
  /// The identifier has an entry with this value and version.
  Present {
    /// Commitment to the credential key entitled to authorize writes to this entry.
    credential_commitment: Fp,
    /// Current opaque end-to-end encryption key.
    e2ee_key: E2eeKey,
    /// Number of writes the entry has received.
    version: u64,
  },
  /// The identifier has never been written.
  Absent,
}

/// Verifies an opening against a dictionary commitment a verified head fixed.
pub fn verify_lookup(
  root: Fp,
  depth: usize,
  did: Did,
  proof: &LookupProof,
) -> Result<LookupResult, AuthDictError> {
  let key = DictKey::from_field(dict_key(did));
  // The reserved bounds have no entry and no absence proof: neither branch may answer for them.
  if key.is_reserved() {
    return Err(AuthDictError::InvalidEncoding);
  }
  match proof {
    LookupProof::Present(present) => {
      if present.leaf.key != key || !present.verify(root, depth) {
        return Err(AuthDictError::InvalidCommitment);
      }
      Ok(LookupResult::Present {
        credential_commitment: present.leaf.credential_commitment,
        e2ee_key: e2ee_key_from_limbs([present.leaf.value_hi, present.leaf.value_lo])?,
        version: present.leaf.version,
      })
    }
    LookupProof::Absent(absent) => {
      if absent.query != key || !absent.verify(root, depth) {
        return Err(AuthDictError::InvalidCommitment);
      }
      Ok(LookupResult::Absent)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::super::{commitment::DictTree, hash::credential_key_commitment};
  use super::*;

  #[test]
  fn present_and_absent_identifiers_both_verify() {
    let depth = 4;
    let did = Did([1; 32]);
    let missing = Did([2; 32]);
    let commitment = credential_key_commitment(Fp::from(3), Fp::from(4), [7; 16]);
    let e2ee_key = E2eeKey([5; 32]);

    let mut dictionary = DictTree::new(depth).unwrap();
    dictionary
      .write(DictKey::from_field(dict_key(did)), commitment, e2ee_key)
      .unwrap();

    let present = LookupProof::Present(
      dictionary
        .membership(DictKey::from_field(dict_key(did)))
        .unwrap(),
    );
    assert_eq!(
      verify_lookup(dictionary.root(), depth, did, &present).unwrap(),
      LookupResult::Present {
        credential_commitment: commitment,
        e2ee_key,
        version: 1,
      }
    );

    let absent = LookupProof::Absent(
      dictionary
        .absence(DictKey::from_field(dict_key(missing)))
        .unwrap(),
    );
    assert_eq!(
      verify_lookup(dictionary.root(), depth, missing, &absent).unwrap(),
      LookupResult::Absent
    );

    // An opening answers only for the identifier it names, and only under the proven commitment.
    assert_eq!(
      verify_lookup(dictionary.root(), depth, missing, &present),
      Err(AuthDictError::InvalidCommitment)
    );
    assert_eq!(
      verify_lookup(dictionary.root() + Fp::from(1), depth, did, &present),
      Err(AuthDictError::InvalidCommitment)
    );
  }
}
