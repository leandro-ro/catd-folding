//! The folding instantiation: engines, deployment setup, and the running proof.

pub use nova_snark::provider::execution::ProverExecution;

use super::profile::{Fp, PARAMETER_SUITE_ID};
use bincode::{config, serde::encode_to_vec};
use nova_snark::{
  nova::{
    CompressedSNARK as NovaCompressedSNARK, ProverKey as NovaProverKey,
    PublicParams as NovaPublicParams, RecursiveSNARK as NovaRecursiveSNARK,
    VerifierKey as NovaVerifierKey,
  },
  provider::ipa_pc::EvaluationEngine,
  spartan::snark::RelaxedR1CSSNARK,
  traits::snark::RelaxedR1CSSNARKTrait,
};
use sha2::{Digest, Sha256};

use super::{
  circuit::{
    state::{State, STATE_ARITY},
    write::{WriteCircuit, WriteWitness},
  },
  commitment::{DictKey, DictTree},
  credential::{CredentialClaims, CredentialScheme, DefaultCredential},
  encoding::{limb_from_be_bytes, public_key_to_fields},
  gadgets::poseidon::{
    CREDENTIAL_DOMAIN, CRED_KEY_DOMAIN, DEPLOYMENT_DOMAIN, DICT_EMPTY_DOMAIN, DICT_LEAF_DOMAIN,
    DID_DOMAIN, HASH_SUITE_VERSION, HISTORY_EXTEND_DOMAIN, HISTORY_INIT_DOMAIN, ISSUER_DOMAIN,
    LEAF_SPONGE_RATE, MERKLE_NODE_DOMAIN, PARAMETERS_DOMAIN, WRITE_DOMAIN,
  },
  hash::{deployment_digest, dict_key, history_init, issuer_commitment, parameters_digest},
  types::{AuthDictError, Did, E2eeKey, PublicKey, SignatureBytes, SCALAR_ONE},
};

/// Primary and secondary engines for the deployment.
pub use super::profile::{JerryEngine, TomEngine};
/// Non-preprocessing IPA Spartan over the primary relaxed R1CS.
pub type TomIpaSpartan = RelaxedR1CSSNARK<TomEngine, EvaluationEngine<TomEngine>>;
/// Non-preprocessing IPA Spartan over the secondary relaxed R1CS.
pub type JerryIpaSpartan = RelaxedR1CSSNARK<JerryEngine, EvaluationEngine<JerryEngine>>;

/// The step circuit this deployment folds with the default credential.
pub type StepCircuit = WriteCircuit<DefaultCredential>;
/// The witness one step consumes with the default credential.
pub type StepWitness = WriteWitness<DefaultCredential>;
/// Nova public parameters for a credential scheme's step circuit.
pub type PublicParams<C = DefaultCredential> =
  NovaPublicParams<TomEngine, JerryEngine, WriteCircuit<C>>;
/// The running recursive proof, extended one write at a time.
pub type RecursiveProof<C = DefaultCredential> =
  NovaRecursiveSNARK<TomEngine, JerryEngine, WriteCircuit<C>>;
/// The compressed proof a published head carries.
pub type CompressedProof<C = DefaultCredential> =
  NovaCompressedSNARK<TomEngine, JerryEngine, WriteCircuit<C>, TomIpaSpartan, JerryIpaSpartan>;
/// Prover key for compression.
pub type ProverKey<C = DefaultCredential> =
  NovaProverKey<TomEngine, JerryEngine, WriteCircuit<C>, TomIpaSpartan, JerryIpaSpartan>;
/// Verifier key for compressed heads.
pub type VerifierKey<C = DefaultCredential> =
  NovaVerifierKey<TomEngine, JerryEngine, WriteCircuit<C>, TomIpaSpartan, JerryIpaSpartan>;

/// Public configuration fixed for one CATD deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemConfig {
  /// Depth of the dictionary tree, so capacity is `2^depth - 1` identifiers.
  pub tree_depth: usize,
  /// Fresh deployment nonce bound into the deployment identifier.
  pub nonce: [u8; 32],
}

/// Immutable parameters, compression keys, and pinned genesis state, validated during setup.
pub struct SystemParameters<C: CredentialScheme = DefaultCredential> {
  /// Configuration used during setup.
  config: SystemConfig,
  /// Validated issuer public key.
  issuer: PublicKey,
  /// Poseidon commitment to the issuer key, denoted `rho_I`.
  issuer_commitment: Fp,
  /// SHA-256 digest of the canonical compressed verifier key.
  verifier_key_digest: [u8; 32],
  /// Poseidon commitment to the fixed implementation parameters.
  parameter_digest: Fp,
  /// Deployment identifier binding the trust anchor, the circuit, the parameters, and the nonce.
  delta: Fp,
  /// Pinned initial state.
  genesis: State,
  /// Nova public parameters.
  public_params: PublicParams<C>,
  /// Compression prover key.
  prover_key: ProverKey<C>,
  /// Compression verifier key.
  verifier_key: VerifierKey<C>,
}

impl<C: CredentialScheme> SystemParameters<C> {
  pub fn config(&self) -> &SystemConfig {
    &self.config
  }
  pub fn issuer(&self) -> PublicKey {
    self.issuer
  }
  pub fn issuer_commitment(&self) -> Fp {
    self.issuer_commitment
  }
  pub fn verifier_key_digest(&self) -> [u8; 32] {
    self.verifier_key_digest
  }
  pub fn parameter_digest(&self) -> Fp {
    self.parameter_digest
  }
  pub fn delta(&self) -> Fp {
    self.delta
  }
  pub fn genesis(&self) -> State {
    self.genesis
  }
  pub fn public_params(&self) -> &PublicParams<C> {
    &self.public_params
  }
  pub fn prover_key(&self) -> &ProverKey<C> {
    &self.prover_key
  }
  pub fn verifier_key(&self) -> &VerifierKey<C> {
    &self.verifier_key
  }

  /// Generates public parameters and pins the genesis state and the deployment identifier.
  /// Rejects depths outside the even values of `2..=62` and issuer keys that are not affine
  /// points on the suite curve.
  pub fn setup(config: SystemConfig, issuer: PublicKey) -> Result<Self, AuthDictError> {
    if !supported_depth(config.tree_depth) {
      return Err(AuthDictError::InvalidEncoding);
    }
    issuer.verifying_key()?;
    let (issuer_x, issuer_y) = public_key_to_fields(issuer)?;

    let (template, empty_root) = template_circuit::<C>(config.tree_depth, issuer)?;
    let public_params = PublicParams::<C>::setup(
      &template,
      &*TomIpaSpartan::ck_floor(),
      &*JerryIpaSpartan::ck_floor(),
    )
    .map_err(proof_error)?;
    let (prover_key, verifier_key) =
      CompressedProof::<C>::setup(&public_params).map_err(proof_error)?;

    let verifier_key_digest = verifier_key_digest(&verifier_key)?;
    let issuer_commitment = issuer_commitment(issuer_x, issuer_y);
    let parameter_digest = implementation_parameter_digest::<C>(config.tree_depth);
    let delta = deployment_identifier(
      issuer_commitment,
      verifier_key_digest,
      parameter_digest,
      config.nonce,
    );

    let parameters = Self {
      config,
      issuer,
      issuer_commitment,
      verifier_key_digest,
      parameter_digest,
      delta,
      genesis: State {
        delta,
        issuer_commitment,
        root: empty_root,
        entry_count: 0,
        history_hash: history_init(delta),
      },
      public_params,
      prover_key,
      verifier_key,
    };
    parameters.validate()?;
    Ok(parameters)
  }

  /// Rederives every deployment-bound value, establishing internal consistency; a verifier still
  /// compares [`Self::delta`] against the externally published identifier.
  pub fn validate(&self) -> Result<(), AuthDictError> {
    if !supported_depth(self.config.tree_depth) {
      return Err(AuthDictError::InvalidEncoding);
    }
    self.issuer.verifying_key()?;
    let (issuer_x, issuer_y) = public_key_to_fields(self.issuer)?;

    let verifier_key_digest = verifier_key_digest(&self.verifier_key)?;
    if self.issuer_commitment != issuer_commitment(issuer_x, issuer_y)
      || self.parameter_digest != implementation_parameter_digest::<C>(self.config.tree_depth)
      || self.verifier_key_digest != verifier_key_digest
    {
      return Err(AuthDictError::InvalidHead);
    }
    let delta = deployment_identifier(
      self.issuer_commitment,
      self.verifier_key_digest,
      self.parameter_digest,
      self.config.nonce,
    );
    let genesis = State {
      delta,
      issuer_commitment: self.issuer_commitment,
      root: DictTree::new(self.config.tree_depth)
        .map_err(|error| AuthDictError::Proof(format!("genesis dictionary: {error:?}")))?
        .root(),
      entry_count: 0,
      history_hash: history_init(delta),
    };
    if delta != self.delta || genesis != self.genesis {
      return Err(AuthDictError::InvalidHead);
    }
    Ok(())
  }
}

/// Appends one step to an optional running proof; the first append needs [`RecursiveProof::new`]
/// plus one `prove_step`, which only exposes the already-evaluated first step.
pub(crate) fn append_step<C: CredentialScheme>(
  proof: &mut Option<RecursiveProof<C>>,
  public_params: &PublicParams<C>,
  genesis: State,
  circuit: &WriteCircuit<C>,
) -> Result<(), AuthDictError> {
  if let Some(proof) = proof {
    proof
      .prove_step(public_params, circuit)
      .map_err(proof_error)
  } else {
    let mut first = RecursiveProof::<C>::new(public_params, circuit, &genesis.to_fields())
      .map_err(proof_error)?;
    first
      .prove_step(public_params, circuit)
      .map_err(proof_error)?;
    *proof = Some(first);
    Ok(())
  }
}

/// Builds a circuit of the right shape for parameter generation; only the shape is read, so the
/// witness needs to synthesize, not satisfy.
fn template_circuit<C: CredentialScheme>(
  depth: usize,
  issuer: PublicKey,
) -> Result<(WriteCircuit<C>, Fp), AuthDictError> {
  let (issuer_x, issuer_y) = public_key_to_fields(issuer)?;
  let did = Did([0x54; 32]);
  let key = DictKey::from_field(dict_key(did));
  if key.is_reserved() {
    return Err(AuthDictError::InvalidEncoding);
  }
  // The issuer key doubles as the template credential key: the gadget derives a witness point
  // from it, so it has to be a real point of the curve.
  let credential = C::unendorsed(CredentialClaims {
    did,
    credential_key: issuer,
  });
  let mut dictionary = DictTree::new(depth)
    .map_err(|error| AuthDictError::Proof(format!("template dictionary: {error:?}")))?;
  let empty_root = dictionary.root();
  let write = dictionary
    .write(
      key,
      super::hash::credential_key_commitment(issuer_x, issuer_y, [0; 16]),
      E2eeKey([0; 32]),
    )
    .map_err(|error| AuthDictError::Proof(format!("template write: {error:?}")))?;

  Ok((
    WriteCircuit {
      depth,
      witness: WriteWitness {
        credential,
        credential_salt: [0; 16],
        issuer_x,
        issuer_y,
        write,
        new_value: E2eeKey([0; 32]),
        holder_signature: SignatureBytes {
          r: SCALAR_ONE,
          s: SCALAR_ONE,
        },
        publish: false,
      },
    },
    empty_root,
  ))
}

/// Depths are even index-bit counts below the 64-bit counter width.
fn supported_depth(depth: usize) -> bool {
  (2..=62).contains(&depth) && depth.is_multiple_of(2)
}

fn verifier_key_digest<C: CredentialScheme>(
  verifier_key: &VerifierKey<C>,
) -> Result<[u8; 32], AuthDictError> {
  encode_to_vec(verifier_key, config::legacy())
    .map(|encoded| Sha256::digest(encoded).into())
    .map_err(|error| AuthDictError::Proof(format!("verifier-key serialization failed: {error}")))
}

fn digest_limbs(digest: [u8; 32]) -> [Fp; 2] {
  [
    limb_from_be_bytes(digest[..16].try_into().expect("digest half has 16 bytes")),
    limb_from_be_bytes(digest[16..].try_into().expect("digest half has 16 bytes")),
  ]
}

fn deployment_identifier(
  issuer_commitment: Fp,
  verifier_key_digest: [u8; 32],
  parameter_digest: Fp,
  nonce: [u8; 32],
) -> Fp {
  let vk = digest_limbs(verifier_key_digest);
  let nonce = digest_limbs(nonce);
  deployment_digest(&[
    issuer_commitment,
    vk[0],
    vk[1],
    parameter_digest,
    nonce[0],
    nonce[1],
  ])
}

fn implementation_parameter_digest<C: CredentialScheme>(tree_depth: usize) -> Fp {
  let mut fields = vec![
    Fp::from(tree_depth as u64),
    Fp::from(STATE_ARITY as u64),
    Fp::from(C::SCHEME_TAG),
    Fp::from(HASH_SUITE_VERSION),
    // Keep existing deployment IDs stable. The 384 primary S-box uses 5 despite this legacy 7.
    Fp::from(7),
    Fp::from(LEAF_SPONGE_RATE as u64),
    Fp::from(64),
    Fp::from(128),
    Fp::from(MERKLE_NODE_DOMAIN as u64),
    Fp::from(DICT_EMPTY_DOMAIN as u64),
    Fp::from(DICT_LEAF_DOMAIN as u64),
    Fp::from(DID_DOMAIN as u64),
    Fp::from(ISSUER_DOMAIN as u64),
    Fp::from(CRED_KEY_DOMAIN as u64),
    Fp::from(CREDENTIAL_DOMAIN as u64),
    Fp::from(WRITE_DOMAIN as u64),
    Fp::from(PARAMETERS_DOMAIN as u64),
    Fp::from(DEPLOYMENT_DOMAIN as u64),
    Fp::from(HISTORY_INIT_DOMAIN as u64),
    Fp::from(HISTORY_EXTEND_DOMAIN as u64),
  ];
  fields.extend(PARAMETER_SUITE_ID.map(Fp::from));
  parameters_digest(&fields)
}

pub(crate) fn proof_error(error: impl core::fmt::Display) -> AuthDictError {
  AuthDictError::Proof(error.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn setup_rejects_invalid_depths_and_issuer_points() {
    let invalid = PublicKey {
      x: SCALAR_ONE,
      y: SCALAR_ONE,
    };
    for depth in [1, 3, 64, 2] {
      assert_eq!(
        SystemParameters::<DefaultCredential>::setup(
          SystemConfig {
            tree_depth: depth,
            nonce: [0; 32],
          },
          invalid,
        )
        .err(),
        Some(AuthDictError::InvalidEncoding)
      );
    }
  }

  fn test_parameters() -> SystemParameters {
    let key = super::super::profile::ecdsa::SigningKey::from_slice(
      &[1; super::super::profile::FIELD_BYTES],
    )
    .unwrap();
    let issuer = PublicKey::from(key.verifying_key());
    SystemParameters::<DefaultCredential>::setup(
      SystemConfig {
        tree_depth: 2,
        nonce: [0; 32],
      },
      issuer,
    )
    .unwrap()
  }

  /// Every deployment-bound field is rederived on validation; a mutation to any of them is
  /// detected. The genesis state carries the initialized history commitment.
  #[test]
  fn validation_rederives_every_deployment_field() {
    let mut parameters = test_parameters();
    assert_eq!(
      parameters.genesis().history_hash,
      history_init(parameters.delta())
    );
    parameters.validate().unwrap();

    let original = (
      parameters.config,
      parameters.issuer,
      parameters.issuer_commitment,
      parameters.verifier_key_digest,
      parameters.parameter_digest,
      parameters.delta,
      parameters.genesis,
    );
    let changes: [fn(&mut SystemParameters); 9] = [
      |p| p.config.tree_depth = 3,
      |p| p.config.nonce[0] ^= 1,
      |p| p.issuer.x.fill(0),
      |p| p.issuer_commitment += Fp::from(1),
      |p| p.verifier_key_digest[0] ^= 1,
      |p| p.parameter_digest += Fp::from(1),
      |p| p.delta += Fp::from(1),
      |p| p.genesis.entry_count = 1,
      |p| p.genesis.history_hash += Fp::from(1),
    ];
    for change in changes {
      change(&mut parameters);
      assert!(parameters.validate().is_err());
      (
        parameters.config,
        parameters.issuer,
        parameters.issuer_commitment,
        parameters.verifier_key_digest,
        parameters.parameter_digest,
        parameters.delta,
        parameters.genesis,
      ) = original;
    }
  }

  /// The parameter digest binds the suite constants — including the history domains and the leaf
  /// sponge — and the deployment identifier binds every one of its inputs.
  #[test]
  fn deployment_digests_bind_their_inputs() {
    assert_eq!((HASH_SUITE_VERSION, LEAF_SPONGE_RATE), (4, 6));
    let parameters = |init: u32, extend: u32| {
      let mut fields = vec![
        Fp::from(8),
        Fp::from(STATE_ARITY as u64),
        Fp::from(DefaultCredential::SCHEME_TAG),
        Fp::from(HASH_SUITE_VERSION),
        Fp::from(7),
        Fp::from(LEAF_SPONGE_RATE as u64),
        Fp::from(64),
        Fp::from(128),
        Fp::from(MERKLE_NODE_DOMAIN as u64),
        Fp::from(DICT_EMPTY_DOMAIN as u64),
        Fp::from(DICT_LEAF_DOMAIN as u64),
        Fp::from(DID_DOMAIN as u64),
        Fp::from(ISSUER_DOMAIN as u64),
        Fp::from(CRED_KEY_DOMAIN as u64),
        Fp::from(CREDENTIAL_DOMAIN as u64),
        Fp::from(WRITE_DOMAIN as u64),
        Fp::from(PARAMETERS_DOMAIN as u64),
        Fp::from(DEPLOYMENT_DOMAIN as u64),
        Fp::from(init as u64),
        Fp::from(extend as u64),
      ];
      fields.extend(PARAMETER_SUITE_ID.map(Fp::from));
      parameters_digest(&fields)
    };
    let base = parameters(HISTORY_INIT_DOMAIN, HISTORY_EXTEND_DOMAIN);
    assert_eq!(
      implementation_parameter_digest::<DefaultCredential>(8),
      base
    );
    assert_ne!(
      implementation_parameter_digest::<DefaultCredential>(8),
      implementation_parameter_digest::<DefaultCredential>(9)
    );
    for (init, extend) in [
      (HISTORY_INIT_DOMAIN + 1, HISTORY_EXTEND_DOMAIN),
      (HISTORY_INIT_DOMAIN, HISTORY_EXTEND_DOMAIN + 1),
      (2, HISTORY_EXTEND_DOMAIN),
      (HISTORY_INIT_DOMAIN, HISTORY_EXTEND_DOMAIN),
    ] {
      assert_eq!(
        parameters(init, extend) != base,
        (init, extend) != (HISTORY_INIT_DOMAIN, HISTORY_EXTEND_DOMAIN)
      );
    }
    // A suite with the legacy 8-field leaf (version 2, no sponge rate) is a different deployment.
    let legacy = parameters_digest(&[
      Fp::from(8),
      Fp::from(STATE_ARITY as u64),
      Fp::from(DefaultCredential::SCHEME_TAG),
      Fp::from(2),
      Fp::from(7),
      Fp::from(64),
      Fp::from(128),
      Fp::from(MERKLE_NODE_DOMAIN as u64),
      Fp::from(DICT_EMPTY_DOMAIN as u64),
      Fp::from(DICT_LEAF_DOMAIN as u64),
      Fp::from(DID_DOMAIN as u64),
      Fp::from(ISSUER_DOMAIN as u64),
      Fp::from(CRED_KEY_DOMAIN as u64),
      Fp::from(CREDENTIAL_DOMAIN as u64),
      Fp::from(WRITE_DOMAIN as u64),
      Fp::from(PARAMETERS_DOMAIN as u64),
      Fp::from(DEPLOYMENT_DOMAIN as u64),
      Fp::from(HISTORY_INIT_DOMAIN as u64),
      Fp::from(HISTORY_EXTEND_DOMAIN as u64),
    ]);
    assert_ne!(base, legacy);

    let delta = deployment_identifier(Fp::from(7), [1; 32], base, [3; 32]);
    for (issuer, vk, params, nonce) in [
      (Fp::from(8), [1; 32], base, [3; 32]),
      (Fp::from(7), [2; 32], base, [3; 32]),
      (Fp::from(7), [1; 32], legacy, [3; 32]),
      (Fp::from(7), [1; 32], base, [4; 32]),
    ] {
      assert_ne!(delta, deployment_identifier(issuer, vk, params, nonce));
    }
  }
}
