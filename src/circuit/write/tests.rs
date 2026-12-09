use super::super::super::profile::ecdsa::{
  signature::hazmat::PrehashSigner, Signature, SigningKey,
};
use super::super::super::profile::{TomEngine, FIELD_BYTES};
use super::super::super::{
  circuit::state::State,
  commitment::DictTree,
  credential::{poseidon_ecdsa::PoseidonEcdsaCredential, CredentialClaims},
  hash::{
    credential_key_commitment, dict_key, history_extend, history_init, prehash, write_digest,
  },
  types::{Did, PublicKey},
};
use super::*;
use nova_snark::frontend::{shape_cs::ShapeCS, test_cs::TestConstraintSystem};
use rand_core::OsRng;

const DEPTH: usize = 4;
const CREDENTIAL_SALT: CredentialSalt = [7; 16];

type Circuit = WriteCircuit<PoseidonEcdsaCredential>;
type StateMutation = (&'static str, fn(&mut State));

fn key_pair() -> (SigningKey, PublicKey) {
  let signing = SigningKey::random(&mut OsRng);
  let public = PublicKey::from(signing.verifying_key());
  (signing, public)
}

fn sign(key: &SigningKey, digest: [u8; FIELD_BYTES]) -> SignatureBytes {
  let signature: Signature = key.sign_prehash(&digest).unwrap();
  signature.into()
}

/// A deployment holding just enough state to build well-formed steps.
struct Deployment {
  issuer_signing: SigningKey,
  issuer_x: Fp,
  issuer_y: Fp,
  delta: Fp,
  dictionary: DictTree,
  state: State,
}

impl Deployment {
  fn new() -> Self {
    let (issuer_signing, issuer) = key_pair();
    let (issuer_x, issuer_y) = super::super::super::encoding::public_key_to_fields(issuer).unwrap();
    let delta = Fp::from(0x0d_e1_7a);
    let dictionary = DictTree::new(DEPTH).unwrap();
    let state = State {
      delta,
      issuer_commitment: super::super::super::hash::issuer_commitment(issuer_x, issuer_y),
      root: dictionary.root(),
      entry_count: 0,
      history_hash: history_init(delta),
    };
    Self {
      issuer_signing,
      issuer_x,
      issuer_y,
      delta,
      dictionary,
      state,
    }
  }

  /// Applies one write and returns the step that proves it, with the state it starts from.
  fn step(
    &mut self,
    holder: &SigningKey,
    holder_key: PublicKey,
    did: Did,
    value: E2eeKey,
    publish: bool,
  ) -> (Circuit, State, State) {
    let claims = CredentialClaims {
      did,
      credential_key: holder_key,
    };
    let key = DictKey::from_field(dict_key(did));
    let (x, y) = super::super::super::encoding::public_key_to_fields(holder_key).unwrap();
    let commitment = credential_key_commitment(x, y, CREDENTIAL_SALT);
    let is_first = self.dictionary.entry(key).is_none();
    let version = self
      .dictionary
      .entry(key)
      .map_or(1, |leaf| leaf.version + 1);
    let credential = if is_first {
      PoseidonEcdsaCredential::issue(&self.issuer_signing, did, holder_key)
    } else {
      PoseidonEcdsaCredential::unendorsed(claims)
    };
    let holder_signature = sign(
      holder,
      prehash(write_digest(self.delta, did, commitment, value, version)),
    );

    let before = self.state;
    let write = self.dictionary.write(key, commitment, value).unwrap();
    let history_hash = if publish {
      history_extend(self.dictionary.root(), before.history_hash)
    } else {
      before.history_hash
    };
    self.state = State {
      root: self.dictionary.root(),
      entry_count: self.dictionary.entry_count(),
      history_hash,
      ..before
    };
    (
      WriteCircuit {
        depth: DEPTH,
        witness: WriteWitness {
          credential,
          credential_salt: CREDENTIAL_SALT,
          issuer_x: self.issuer_x,
          issuer_y: self.issuer_y,
          write,
          new_value: value,
          holder_signature,
          publish,
        },
      },
      before,
      self.state,
    )
  }
}

fn synthesize(circuit: &Circuit, state: State) -> (TestConstraintSystem<Fp>, Vec<Fp>) {
  let mut cs = TestConstraintSystem::<Fp>::new();
  let z = state
    .to_fields()
    .iter()
    .enumerate()
    .map(|(i, value)| {
      AllocatedNum::alloc(cs.namespace(|| format!("z {i}")), || Ok(*value)).unwrap()
    })
    .collect::<Vec<_>>();
  let output = circuit
    .synthesize(&mut cs, &z)
    .unwrap()
    .iter()
    .map(|value| value.get_value().unwrap())
    .collect();
  (cs, output)
}

/// The R1CS shape of one step: constraints, witness variables, and public inputs.
fn shape(circuit: &Circuit, state: State) -> (usize, usize, usize) {
  let mut cs = ShapeCS::<TomEngine>::new();
  let z = state
    .to_fields()
    .iter()
    .enumerate()
    .map(|(i, value)| {
      AllocatedNum::alloc(cs.namespace(|| format!("z {i}")), || Ok(*value)).unwrap()
    })
    .collect::<Vec<_>>();
  circuit.synthesize(&mut cs, &z).unwrap();
  (cs.num_constraints(), cs.num_aux(), cs.num_inputs())
}

#[test]
fn a_first_write_creates_the_entry_and_a_later_write_replaces_it() {
  let mut deployment = Deployment::new();
  let (holder, holder_key) = key_pair();
  let did = Did([0x42; 32]);

  let (first, before, after) = deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), false);
  let (cs, output) = synthesize(&first, before);
  assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  assert_eq!(output, after.to_fields());
  assert_eq!(after.entry_count, 1);

  let (later, before, after) = deployment.step(&holder, holder_key, did, E2eeKey([2; 32]), false);
  let (cs, output) = synthesize(&later, before);
  assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  assert_eq!(output, after.to_fields());
  assert_eq!(
    after.entry_count, 1,
    "a later write registers no identifier"
  );
}

/// First and later writes, published or not, are one shape.
#[test]
fn every_case_has_one_shape() {
  let (holder, holder_key) = key_pair();
  let did = Did([0x42; 32]);
  let mut shapes = Vec::new();
  for publish in [false, true] {
    let mut deployment = Deployment::new();
    let (first, before, _) = deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), publish);
    shapes.push(shape(&first, before));
    let (later, before, _) = deployment.step(&holder, holder_key, did, E2eeKey([2; 32]), publish);
    shapes.push(shape(&later, before));
  }
  assert!(shapes.windows(2).all(|pair| pair[0] == pair[1]));
}

/// Every dishonest witness leaves the one relation unsatisfied.
#[test]
fn dishonest_witnesses_are_rejected() {
  let mut deployment = Deployment::new();
  let (holder, holder_key) = key_pair();
  let did = Did([0x42; 32]);
  let (base_circuit, base_state, _) =
    deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), false);

  for (label, tamper) in [
    (
      "holder signature",
      Box::new(|c: &mut Circuit| {
        c.witness.holder_signature.r = [1; FIELD_BYTES];
      }) as Box<dyn FnOnce(&mut Circuit)>,
    ),
    (
      "issuer endorsement on a first write",
      Box::new(|c: &mut Circuit| {
        c.witness.credential = PoseidonEcdsaCredential::unendorsed(CredentialClaims {
          did,
          credential_key: holder_key,
        });
      }),
    ),
    (
      "a first write's position",
      Box::new(|c: &mut Circuit| {
        c.witness.write.entry_index += 1;
        c.witness.write.entry_path.index += 1;
      }),
    ),
  ] {
    let mut circuit = base_circuit.clone();
    tamper(&mut circuit);
    assert!(
      !synthesize(&circuit, base_state).0.is_satisfied(),
      "{label} must not satisfy the step"
    );
  }

  let mutations: [StateMutation; 3] = [
    ("issuer commitment", |s| s.issuer_commitment += Fp::ONE),
    ("dictionary root", |s| s.root += Fp::ONE),
    ("entry count", |s| s.entry_count = u64::MAX),
  ];
  for (label, mutate) in mutations {
    let mut state = base_state;
    mutate(&mut state);
    assert!(
      !synthesize(&base_circuit, state).0.is_satisfied(),
      "a mutated {label} must not satisfy the step"
    );
  }

  let mut changed_salt = base_circuit.clone();
  changed_salt.witness.credential_salt[0] ^= 1;
  assert!(!synthesize(&changed_salt, base_state).0.is_satisfied());

  // A later write under another credential key: the entry pins the key of the first write.
  deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), false);
  let (intruder, intruder_key) = key_pair();
  let key = DictKey::from_field(dict_key(did));
  let (x, y) = super::super::super::encoding::public_key_to_fields(intruder_key).unwrap();
  let intruder_commitment = credential_key_commitment(x, y, CREDENTIAL_SALT);
  let entry = deployment.dictionary.entry(key).unwrap();
  let write = deployment
    .dictionary
    .clone()
    .write(key, entry.credential_commitment, E2eeKey([2; 32]))
    .unwrap();
  let intruder_write = WriteCircuit {
    depth: DEPTH,
    witness: WriteWitness {
      credential: PoseidonEcdsaCredential::unendorsed(CredentialClaims {
        did,
        credential_key: intruder_key,
      }),
      credential_salt: CREDENTIAL_SALT,
      issuer_x: deployment.issuer_x,
      issuer_y: deployment.issuer_y,
      write,
      new_value: E2eeKey([2; 32]),
      holder_signature: sign(
        &intruder,
        prehash(write_digest(
          deployment.delta,
          did,
          intruder_commitment,
          E2eeKey([2; 32]),
          2,
        )),
      ),
      publish: false,
    },
  };
  assert!(!synthesize(&intruder_write, deployment.state)
    .0
    .is_satisfied());

  // The shape of a first write replayed against an occupied key: no leaf's successor range
  // contains a key that already has one.
  let (x, y) = super::super::super::encoding::public_key_to_fields(holder_key).unwrap();
  let commitment = credential_key_commitment(x, y, CREDENTIAL_SALT);
  let sentinel = deployment.dictionary.membership(key).unwrap();
  let mut write = deployment
    .dictionary
    .clone()
    .write(key, commitment, E2eeKey([3; 32]))
    .unwrap();
  write.entry_before = None;
  write.splice_before = sentinel.leaf;
  let replayed_first = WriteCircuit {
    depth: DEPTH,
    witness: WriteWitness {
      credential: PoseidonEcdsaCredential::issue(&deployment.issuer_signing, did, holder_key),
      credential_salt: CREDENTIAL_SALT,
      issuer_x: deployment.issuer_x,
      issuer_y: deployment.issuer_y,
      write,
      new_value: E2eeKey([3; 32]),
      holder_signature: sign(
        &holder,
        prehash(write_digest(
          deployment.delta,
          did,
          commitment,
          E2eeKey([3; 32]),
          1,
        )),
      ),
      publish: false,
    },
  };
  assert!(!synthesize(&replayed_first, deployment.state)
    .0
    .is_satisfied());
}

/// The publication bit selects the history transition: carried unpublished, extended with the
/// post-write root when published, and a forged input is carried or extended, never corrected.
#[test]
fn the_history_commitment_tracks_only_published_writes() {
  let mut deployment = Deployment::new();
  let (holder, holder_key) = key_pair();
  let did = Did([0x42; 32]);

  let (circuit, before, after) = deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), false);
  let (cs, output) = synthesize(&circuit, before);
  assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  assert_eq!(output, after.to_fields());
  assert_eq!(after.history_hash, before.history_hash);
  assert_ne!(after.root, before.root);

  let mut deployment = Deployment::new();
  let (circuit, before, after) = deployment.step(&holder, holder_key, did, E2eeKey([1; 32]), true);
  let (cs, output) = synthesize(&circuit, before);
  assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
  assert_eq!(output, after.to_fields());
  assert_eq!(
    after.history_hash,
    history_extend(after.root, before.history_hash)
  );
  assert_ne!(
    after.history_hash,
    history_extend(before.root, before.history_hash)
  );

  for publish in [false, true] {
    let (circuit, mut before, after) =
      deployment.step(&holder, holder_key, did, E2eeKey([9; 32]), publish);
    before.history_hash += Fp::ONE;
    let (cs, output) = synthesize(&circuit, before);
    assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
    assert_ne!(output, after.to_fields());
    if publish {
      assert_eq!(output[4], history_extend(after.root, before.history_hash));
    } else {
      assert_eq!(output[4], before.history_hash);
    }
  }
}
