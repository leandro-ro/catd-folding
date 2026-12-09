//! Native protocol hashes; each has a circuit counterpart consuming the same domain and encoding.

use super::profile::Fp;

use super::{
  encoding::{did_to_limbs, e2ee_key_to_limbs, fp_to_be_bytes, limb_from_be_bytes},
  gadgets::poseidon::{
    hash_native, CREDENTIAL_DOMAIN, CRED_KEY_DOMAIN, DEPLOYMENT_DOMAIN, DID_DOMAIN,
    HISTORY_EXTEND_DOMAIN, HISTORY_INIT_DOMAIN, ISSUER_DOMAIN, PARAMETERS_DOMAIN, WRITE_DOMAIN,
  },
  types::{CredentialSalt, Did, E2eeKey},
};

/// Maps an identifier to the ordered key its dictionary entry occupies.
pub fn dict_key(did: Did) -> Fp {
  hash_native(DID_DOMAIN, &did_to_limbs(did))
}

/// Commits to the single configured issuer key, denoted `rho_I`.
pub fn issuer_commitment(x: Fp, y: Fp) -> Fp {
  hash_native(ISSUER_DOMAIN, &[x, y])
}

/// Commits to a credential key with the holder's per-entry salt.
pub fn credential_key_commitment(x: Fp, y: Fp, salt: CredentialSalt) -> Fp {
  hash_native(CRED_KEY_DOMAIN, &[x, y, limb_from_be_bytes(&salt)])
}

/// Hashes the certification an issuer signs, binding an identifier to a credential key.
pub fn credential_digest(did: Did, credential_key: (Fp, Fp)) -> Fp {
  let [did_hi, did_lo] = did_to_limbs(did);
  hash_native(
    CREDENTIAL_DOMAIN,
    &[did_hi, did_lo, credential_key.0, credential_key.1],
  )
}

/// Hashes the request a holder signs to authorize one write: the deployment, the raw identifier
/// limbs, the credential-key commitment, the new value limbs, and the version the write installs,
/// so the signature does not replay against a later state.
pub fn write_digest(
  delta: Fp,
  did: Did,
  credential_key_commitment: Fp,
  new_key: E2eeKey,
  version: u64,
) -> Fp {
  let [did_hi, did_lo] = did_to_limbs(did);
  let [key_hi, key_lo] = e2ee_key_to_limbs(new_key);
  hash_native(
    WRITE_DOMAIN,
    &[
      delta,
      did_hi,
      did_lo,
      credential_key_commitment,
      key_hi,
      key_lo,
      Fp::from(version),
    ],
  )
}

/// Initializes the history commitment at genesis, `Hash(deployment)`.
pub fn history_init(delta: Fp) -> Fp {
  hash_native(HISTORY_INIT_DOMAIN, &[delta])
}

/// Extends the history commitment at a publication boundary, `Hash(new_root, old_history_hash)`.
pub fn history_extend(new_root: Fp, history_hash: Fp) -> Fp {
  hash_native(HISTORY_EXTEND_DOMAIN, &[new_root, history_hash])
}

/// Converts a Poseidon digest to the canonical big-endian ECDSA prehash bytes.
pub fn prehash(digest: Fp) -> [u8; super::profile::FIELD_BYTES] {
  fp_to_be_bytes(&digest)
}

/// Commits to fixed public implementation parameters represented as field elements.
pub fn parameters_digest(parameters: &[Fp]) -> Fp {
  hash_native(PARAMETERS_DOMAIN, parameters)
}

/// Derives the deployment identifier from its committed public components.
pub fn deployment_digest(components: &[Fp]) -> Fp {
  hash_native(DEPLOYMENT_DOMAIN, components)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn different_salts_produce_different_commitments_for_the_same_credential_key() {
    let (x, y) = (Fp::from(3), Fp::from(4));
    assert_ne!(
      credential_key_commitment(x, y, [7; 16]),
      credential_key_commitment(x, y, [8; 16])
    );
  }

  /// Deployment, every identifier and value limb, the credential commitment, and the version are
  /// all bound — and the digest signs the identifier, not the derived dictionary key.
  #[test]
  fn write_digests_bind_every_component() {
    let did = Did([1; 32]);
    let value = E2eeKey([2; 32]);
    let kappa = credential_key_commitment(Fp::from(3), Fp::from(4), [7; 16]);
    let base = write_digest(Fp::from(5), did, kappa, value, 1);
    assert_ne!(base, write_digest(Fp::from(6), did, kappa, value, 1));
    assert_ne!(
      base,
      write_digest(Fp::from(5), did, kappa + Fp::from(1), value, 1)
    );
    assert_ne!(base, write_digest(Fp::from(5), did, kappa, value, 2));
    for byte in [0, 31] {
      let mut limbs = [1; 32];
      limbs[byte] ^= 1;
      assert_ne!(base, write_digest(Fp::from(5), Did(limbs), kappa, value, 1));
      let mut limbs = [2; 32];
      limbs[byte] ^= 1;
      assert_ne!(
        base,
        write_digest(Fp::from(5), did, kappa, E2eeKey(limbs), 1)
      );
    }
    assert_ne!(
      base,
      hash_native(
        WRITE_DOMAIN,
        &[
          Fp::from(5),
          dict_key(did),
          kappa,
          e2ee_key_to_limbs(value)[0],
          e2ee_key_to_limbs(value)[1],
          Fp::from(1),
        ]
      )
    );
  }

  /// Init and extend live in separate domains and bind both arguments.
  #[test]
  fn history_hashes_are_domain_separated() {
    let genesis = history_init(Fp::from(7));
    assert_ne!(genesis, history_init(Fp::from(8)));
    assert_ne!(genesis, history_extend(Fp::from(11), genesis));
    assert_ne!(genesis, hash_native(DEPLOYMENT_DOMAIN, &[Fp::from(7)]));
    let extended = history_extend(Fp::from(11), genesis);
    assert_ne!(
      extended,
      hash_native(HISTORY_INIT_DOMAIN, &[Fp::from(11), genesis])
    );
    for (root, parent) in [
      (Fp::from(12), genesis),
      (Fp::from(11), history_init(Fp::from(8))),
    ] {
      assert_ne!(extended, history_extend(root, parent));
    }
  }

  #[test]
  fn credential_digests_bind_identifier_and_key() {
    let base = credential_digest(Did([1; 32]), (Fp::from(3), Fp::from(4)));
    assert_ne!(
      base,
      credential_digest(Did([2; 32]), (Fp::from(3), Fp::from(4)))
    );
    assert_ne!(
      base,
      credential_digest(Did([1; 32]), (Fp::from(5), Fp::from(4)))
    );
  }
}
