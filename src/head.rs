//! Published CATD heads and what verifying one establishes.

use super::profile::Fp;

use super::{
  circuit::state::State,
  credential::{CredentialScheme, DefaultCredential},
  hash::history_extend,
  nova::{proof_error, CompressedProof, ProverExecution, RecursiveProof, SystemParameters},
  types::AuthDictError,
};

/// One CATD publication: a compressed proof, its proven state, and the writes it covers.
pub struct Head<C: CredentialScheme = DefaultCredential> {
  /// Compressed proof of the whole history from the pinned genesis.
  pub proof: CompressedProof<C>,
  /// State declared for the proof.
  pub state: State,
  /// Number of folded steps the proof covers.
  pub steps: usize,
}

/// What may be trusted after a head verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedHead {
  /// Deployment identifier the proven state carries.
  pub delta: Fp,
  /// Tree depth fixed by the deployment parameters.
  pub tree_depth: usize,
  /// Proven dictionary commitment, which openings are checked against.
  pub root: Fp,
  /// Proven number of written identifiers.
  pub entry_count: u64,
  /// Proven history commitment over the published dictionary commitments.
  pub history_hash: Fp,
  /// Number of folded writes behind the state.
  pub steps: usize,
}

impl VerifiedHead {
  /// The checkpoint the first accepted publication extends: the pinned genesis state at step 0.
  pub fn genesis<C: CredentialScheme>(
    parameters: &SystemParameters<C>,
  ) -> Result<Self, AuthDictError> {
    let genesis = parameters.genesis();
    Ok(Self {
      delta: genesis.delta,
      tree_depth: parameters.config().tree_depth,
      root: genesis.root,
      entry_count: genesis.entry_count,
      history_hash: genesis.history_hash,
      steps: 0,
    })
  }

  /// Checks the publication-layer extension rule: this checkpoint follows `previous` only when
  /// its history commitment is one extension of `previous`'s and its step count strictly grows.
  /// Freshness and non-equivocation remain external obligations.
  pub fn check_extension(&self, previous: &VerifiedHead) -> Result<(), AuthDictError> {
    if self.delta != previous.delta
      || self.tree_depth != previous.tree_depth
      || self.steps <= previous.steps
      || self.history_hash != history_extend(self.root, previous.history_hash)
    {
      return Err(AuthDictError::InvalidHead);
    }
    Ok(())
  }
}

impl<C: CredentialScheme> Head<C> {
  /// Compresses the current running proof into a publishable head; Nova's compressed verification
  /// does not admit a zero-step computation. Uses Normal execution; operator publication uses
  /// the operator's selected execution policy.
  pub fn compress(
    parameters: &SystemParameters<C>,
    running: &RecursiveProof<C>,
  ) -> Result<Self, AuthDictError> {
    ProverExecution::normal().run(|| Self::compress_in_context(parameters, running))
  }

  pub(crate) fn compress_in_context(
    parameters: &SystemParameters<C>,
    running: &RecursiveProof<C>,
  ) -> Result<Self, AuthDictError> {
    let steps = running.num_steps();
    if steps == 0 {
      return Err(AuthDictError::InvalidHead);
    }
    let state = State::from_fields(running.outputs())?;
    check_deployment(parameters, state)?;
    let proof =
      CompressedProof::<C>::prove(parameters.public_params(), parameters.prover_key(), running)
        .map_err(proof_error)?;
    Ok(Self {
      proof,
      state,
      steps,
    })
  }

  /// Verifies this head against the deployment parameters and their pinned genesis state,
  /// always using Normal execution.
  pub fn verify(&self, parameters: &SystemParameters<C>) -> Result<VerifiedHead, AuthDictError> {
    ProverExecution::normal().run(|| self.verify_normal(parameters))
  }

  fn verify_normal(&self, parameters: &SystemParameters<C>) -> Result<VerifiedHead, AuthDictError> {
    if self.steps == 0 {
      return Err(AuthDictError::InvalidHead);
    }
    let output = self
      .proof
      .verify(
        parameters.verifier_key(),
        self.steps,
        &parameters.genesis().to_fields(),
      )
      .map_err(proof_error)?;
    let proven = State::from_fields(&output).map_err(|_| AuthDictError::InvalidHead)?;
    if proven != self.state {
      return Err(AuthDictError::InvalidHead);
    }
    check_deployment(parameters, proven)?;
    Ok(VerifiedHead {
      delta: proven.delta,
      tree_depth: parameters.config().tree_depth,
      root: proven.root,
      entry_count: proven.entry_count,
      history_hash: proven.history_hash,
      steps: self.steps,
    })
  }

  /// Verifies this head and checks it extends `previous` per the publication-layer rule, which
  /// for the first accepted publication is [`VerifiedHead::genesis`].
  pub fn verify_extension(
    &self,
    parameters: &SystemParameters<C>,
    previous: &VerifiedHead,
  ) -> Result<VerifiedHead, AuthDictError> {
    let verified = self.verify(parameters)?;
    verified.check_extension(previous)?;
    Ok(verified)
  }
}

/// Checks that a state was produced under this deployment and this trust anchor.
pub(crate) fn check_deployment<C: CredentialScheme>(
  parameters: &SystemParameters<C>,
  state: State,
) -> Result<(), AuthDictError> {
  if state.delta == parameters.delta() && state.issuer_commitment == parameters.issuer_commitment()
  {
    Ok(())
  } else {
    Err(AuthDictError::InvalidHead)
  }
}
