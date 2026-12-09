//! The untrusted CATD operator that applies writes and extends the proof.

use std::{sync::Arc, thread};

use super::profile::ecdsa::signature::hazmat::PrehashVerifier;

use super::{
  circuit::{
    state::State,
    write::{WriteCircuit, WriteWitness},
  },
  commitment::{DictError, DictKey, DictTree},
  credential::{CredentialClaims, CredentialScheme, DefaultCredential},
  encoding::public_key_to_fields,
  hash::{credential_key_commitment, dict_key, history_extend, prehash, write_digest},
  head::{check_deployment, Head, VerifiedHead},
  lookup::{verify_lookup, LookupProof, LookupResult},
  nova::{append_step, ProverExecution, RecursiveProof, SystemParameters},
  types::{AuthDictError, CredentialSalt, Did, E2eeKey, PublicKey, SignatureBytes},
};

/// One authorized write.
#[derive(Clone, Debug)]
pub struct WriteRequest<C: CredentialScheme = DefaultCredential> {
  /// Identifier written and the credential key the write is made under.
  pub claims: CredentialClaims,
  /// The issuer's endorsement of `claims`; required for a first write, unread for a later one.
  pub credential: Option<C::Credential>,
  /// Holder's secret salt for this entry, reused on each write.
  pub credential_salt: CredentialSalt,
  /// Value the write installs.
  pub new_key: E2eeKey,
  /// Holder signature over the digest [`Operator::write_prehash`] returns.
  pub holder_signature: SignatureBytes,
}

/// An in-memory CATD operator: the dictionary, running proof, and shared state.
pub struct Operator<C: CredentialScheme = DefaultCredential> {
  parameters: Arc<SystemParameters<C>>,
  dictionary: DictTree,
  state: State,
  proof: Option<RecursiveProof<C>>,
  execution: ProverExecution,
  /// Whether the latest folded write was marked for publication.
  publish_ready: bool,
}

impl<C: CredentialScheme> Operator<C> {
  /// Creates an operator holding the empty dictionary the deployment pinned as genesis.
  pub fn new(parameters: Arc<SystemParameters<C>>) -> Result<Self, AuthDictError> {
    let dictionary = DictTree::new(parameters.config().tree_depth).map_err(dict_error)?;
    if dictionary.root() != parameters.genesis().root {
      return Err(AuthDictError::InvalidHead);
    }
    Ok(Self {
      state: parameters.genesis(),
      parameters,
      dictionary,
      proof: None,
      execution: ProverExecution::normal(),
      publish_ready: false,
    })
  }

  pub fn parameters(&self) -> &Arc<SystemParameters<C>> {
    &self.parameters
  }

  /// Selects execution for subsequent folds and checkpoints without changing the running proof.
  /// Outstanding background checkpoints retain their captured execution context. A mode switch
  /// cannot recover an operator after a failed update or fold.
  pub fn set_prover_execution(&mut self, execution: ProverExecution) {
    self.execution = execution;
  }

  /// The execution policy selected for subsequent proving operations.
  pub fn prover_execution(&self) -> &ProverExecution {
    &self.execution
  }

  /// The current state, which the running proof attests.
  pub fn state(&self) -> State {
    self.state
  }

  /// Returns the digest a holder signs to authorize the next write under `claims`; it binds the
  /// deployment, identifier, credential-key commitment, value, and installed version.
  pub fn write_prehash(
    &self,
    claims: CredentialClaims,
    credential_salt: CredentialSalt,
    new_key: E2eeKey,
  ) -> Result<[u8; super::profile::FIELD_BYTES], AuthDictError> {
    let (key, commitment) = self.key_and_commitment(claims, credential_salt)?;
    let version = self.next_version(key)?;
    Ok(prehash(write_digest(
      self.parameters.delta(),
      claims.did,
      commitment,
      new_key,
      version,
    )))
  }

  /// Applies one write and extends the proof by one step. `publish` marks the write whose
  /// resulting commitment is published as a checkpoint. It is fixed in the folded step,
  /// not inferred from a later [`Self::publish_checkpoint`] call.
  ///
  /// shortcut: discard the operator after a failed update or fold; add rollback if recovery is needed.
  pub fn write(&mut self, request: WriteRequest<C>, publish: bool) -> Result<(), AuthDictError> {
    check_deployment(&self.parameters, self.state)?;
    let (key, commitment) = self.key_and_commitment(request.claims, request.credential_salt)?;
    let is_first = self.dictionary.entry(key).is_none();

    let credential = match request.credential {
      Some(credential) => {
        if C::verify(&credential, self.parameters.issuer())? != request.claims {
          return Err(AuthDictError::MalformedCredential);
        }
        credential
      }
      None if is_first => return Err(AuthDictError::MalformedCredential),
      None => C::unendorsed(request.claims),
    };

    let digest = self.write_prehash(request.claims, request.credential_salt, request.new_key)?;
    verify_signature(
      request.claims.credential_key,
      digest,
      request.holder_signature,
    )?;

    let write = self
      .dictionary
      .write(key, commitment, request.new_key)
      .map_err(dict_error)?;
    let history_hash = if publish {
      history_extend(self.dictionary.root(), self.state.history_hash)
    } else {
      self.state.history_hash
    };
    let next_state = State {
      root: self.dictionary.root(),
      entry_count: self.dictionary.entry_count(),
      history_hash,
      ..self.state
    };

    let (issuer_x, issuer_y) = public_key_to_fields(self.parameters.issuer())?;
    let circuit = WriteCircuit {
      depth: self.parameters.config().tree_depth,
      witness: WriteWitness {
        credential,
        credential_salt: request.credential_salt,
        issuer_x,
        issuer_y,
        write,
        new_value: request.new_key,
        holder_signature: request.holder_signature,
        publish,
      },
    };
    self.execution.run(|| {
      append_step::<C>(
        &mut self.proof,
        self.parameters.public_params(),
        self.parameters.genesis(),
        &circuit,
      )
    })?;
    let proven = State::from_fields(
      self
        .proof
        .as_ref()
        .ok_or(AuthDictError::InvalidHead)?
        .outputs(),
    )?;
    if proven != next_state {
      return Err(AuthDictError::InvalidHead);
    }

    self.state = next_state;
    self.publish_ready = publish;
    Ok(())
  }

  /// Verifies the running proof without compressing it, always using Normal execution.
  pub fn verify_recursive_state(&self) -> Result<VerifiedHead, AuthDictError> {
    ProverExecution::normal().run(|| self.verify_recursive_state_normal())
  }

  fn verify_recursive_state_normal(&self) -> Result<VerifiedHead, AuthDictError> {
    let proof = self.proof.as_ref().ok_or(AuthDictError::InvalidHead)?;
    let output = proof
      .verify(
        self.parameters.public_params(),
        proof.num_steps(),
        &self.parameters.genesis().to_fields(),
      )
      .map_err(|error| AuthDictError::Proof(error.to_string()))?;
    let proven = State::from_fields(&output)?;
    if proven != self.state {
      return Err(AuthDictError::InvalidHead);
    }
    check_deployment(&self.parameters, proven)?;
    Ok(VerifiedHead {
      delta: proven.delta,
      tree_depth: self.parameters.config().tree_depth,
      root: proven.root,
      entry_count: proven.entry_count,
      history_hash: proven.history_hash,
      steps: proof.num_steps(),
    })
  }

  /// Publishes a checkpoint by compressing the running proof. The honest operator publishes only
  /// a state whose latest write was marked for publication; soundness does not rest on this check.
  pub fn publish_checkpoint(&self) -> Result<Head<C>, AuthDictError> {
    if !self.publish_ready {
      return Err(AuthDictError::InvalidHead);
    }
    let proof = self.proof.as_ref().ok_or(AuthDictError::InvalidHead)?;
    self
      .execution
      .run(|| Head::compress_in_context(&self.parameters, proof))
  }

  /// Publishes a checkpoint from a snapshot of the running proof on a background thread, so writes
  /// keep folding while the checkpoint is produced. It attests the state as of this call, which
  /// must be a marked publication boundary.
  pub fn publish_checkpoint_in_background(
    &self,
  ) -> Result<thread::JoinHandle<Result<Head<C>, AuthDictError>>, AuthDictError> {
    if !self.publish_ready {
      return Err(AuthDictError::InvalidHead);
    }
    let proof = self.proof.clone().ok_or(AuthDictError::InvalidHead)?;
    let parameters = Arc::clone(&self.parameters);
    let execution = self.execution.clone();
    Ok(thread::spawn(move || {
      execution.run(|| Head::compress_in_context(&parameters, &proof))
    }))
  }

  /// Produces an opening for `did` against the current dictionary.
  pub fn lookup_proof(&self, did: Did) -> Result<LookupProof, AuthDictError> {
    let key = self.checked_key(did)?;
    match self.dictionary.membership(key) {
      Ok(present) => Ok(LookupProof::Present(present)),
      Err(DictError::KeyNotFound) => Ok(LookupProof::Absent(
        self.dictionary.absence(key).map_err(dict_error)?,
      )),
      Err(error) => Err(dict_error(error)),
    }
  }

  /// Produces and verifies an opening against the currently proven state.
  pub fn lookup(&self, did: Did) -> Result<LookupResult, AuthDictError> {
    let head = self.verify_recursive_state()?;
    let proof = self.lookup_proof(did)?;
    verify_lookup(head.root, head.tree_depth, did, &proof)
  }

  fn checked_key(&self, did: Did) -> Result<DictKey, AuthDictError> {
    let key = DictKey::from_field(dict_key(did));
    if key.is_reserved() {
      Err(AuthDictError::InvalidEncoding)
    } else {
      Ok(key)
    }
  }

  fn key_and_commitment(
    &self,
    claims: CredentialClaims,
    credential_salt: CredentialSalt,
  ) -> Result<(DictKey, super::profile::Fp), AuthDictError> {
    let key = self.checked_key(claims.did)?;
    let (x, y) = public_key_to_fields(claims.credential_key)?;
    Ok((key, credential_key_commitment(x, y, credential_salt)))
  }

  fn next_version(&self, key: DictKey) -> Result<u64, AuthDictError> {
    match self.dictionary.entry(key) {
      None => Ok(1),
      Some(leaf) => leaf
        .version
        .checked_add(1)
        .ok_or(AuthDictError::CounterExhausted),
    }
  }
}

fn verify_signature(
  key: PublicKey,
  digest: [u8; super::profile::FIELD_BYTES],
  signature: SignatureBytes,
) -> Result<(), AuthDictError> {
  let signature = signature
    .signature()
    .map_err(|_| AuthDictError::InvalidEncoding)?;
  key
    .verifying_key()?
    .verify_prehash(&digest, &signature)
    .map_err(|_| AuthDictError::InvalidSignature)
}

fn dict_error(error: DictError) -> AuthDictError {
  match error {
    DictError::KeyNotFound => AuthDictError::NeverWritten,
    DictError::KeyPresent => AuthDictError::AlreadyWritten,
    DictError::CredentialMismatch => AuthDictError::InvalidSignature,
    DictError::CapacityExhausted => AuthDictError::CapacityExhausted,
    DictError::CounterExhausted => AuthDictError::CounterExhausted,
    DictError::ReservedKey => AuthDictError::InvalidEncoding,
    other => AuthDictError::Proof(format!("dictionary: {other:?}")),
  }
}
