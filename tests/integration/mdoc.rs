use crate::common;
use auth_dict_via_folding::{
  circuit::{
    state::State,
    write::{WriteCircuit, WriteWitness},
  },
  commitment::{DictKey, DictTree},
  credential::{
    mdoc::{MinimalMdocCredential, ValidityDates},
    CredentialClaims, CredentialScheme,
  },
  encoding::public_key_to_fields,
  hash::{
    credential_key_commitment, dict_key, history_extend, history_init, issuer_commitment, prehash,
    write_digest,
  },
  nova::{JerryEngine, JerryIpaSpartan, TomEngine, TomIpaSpartan},
  types::{Did, E2eeKey, P256PublicKey, P256Signature},
};
use halo2curves::secp256r1::Fp;
use nova_snark::{
  frontend::{
    num::AllocatedNum,
    r1cs::{NovaShape, NovaWitness},
    shape_cs::ShapeCS,
    solver::SatisfyingAssignment,
    ConstraintSystem,
  },
  nova::{CompressedSNARK, PublicParams, RecursiveSNARK},
  r1cs::R1CSShape,
  traits::{
    circuit::StepCircuit,
    snark::{default_ck_hint, RelaxedR1CSSNARKTrait},
  },
};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

const DEPTH: usize = 2;
type Circuit = WriteCircuit<MinimalMdocCredential>;
type MdocPublicParams = PublicParams<TomEngine, JerryEngine, Circuit>;
type MdocRecursiveProof = RecursiveSNARK<TomEngine, JerryEngine, Circuit>;
type MdocCompressedProof =
  CompressedSNARK<TomEngine, JerryEngine, Circuit, TomIpaSpartan, JerryIpaSpartan>;

fn signing_key(seed: u8) -> SigningKey {
  SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn public_key(signing: &SigningKey) -> P256PublicKey {
  common::public_key(signing.verifying_key())
}

/// An mdoc deployment at test depth: the issuer key, the dictionary, and the state they agree on.
struct Deployment {
  issuer: SigningKey,
  dictionary: DictTree,
  state: State,
}

impl Deployment {
  fn new(issuer_seed: u8) -> Self {
    let issuer = signing_key(issuer_seed);
    let (x, y) = public_key_to_fields(public_key(&issuer)).unwrap();
    let dictionary = DictTree::new(DEPTH).unwrap();
    let delta = Fp::from(0x6d_64_6f_63);
    let state = State {
      delta,
      issuer_commitment: issuer_commitment(x, y),
      root: dictionary.root(),
      entry_count: 0,
      history_hash: history_init(delta),
    };
    Self {
      issuer,
      dictionary,
      state,
    }
  }

  fn step(
    &mut self,
    holder: &SigningKey,
    did: Did,
    value: E2eeKey,
    publish: bool,
  ) -> (Circuit, State, State) {
    let credential_key = public_key(holder);
    let key = DictKey::from_field(dict_key(did));
    let version = self
      .dictionary
      .entry(key)
      .map_or(1, |leaf| leaf.version + 1);
    let credential = if version == 1 {
      MinimalMdocCredential::issue(&self.issuer, did, credential_key, [did.0[0]; 16]).unwrap()
    } else {
      MinimalMdocCredential::unendorsed(CredentialClaims {
        did,
        credential_key,
      })
    };
    self.step_with_credential(holder, did, value, publish, credential)
  }

  fn step_with_credential(
    &mut self,
    holder: &SigningKey,
    did: Did,
    value: E2eeKey,
    publish: bool,
    credential: MinimalMdocCredential,
  ) -> (Circuit, State, State) {
    let credential_key = public_key(holder);
    let key = DictKey::from_field(dict_key(did));
    let (x, y) = public_key_to_fields(credential_key).unwrap();
    let credential_salt = [0x73; 16];
    let commitment = credential_key_commitment(x, y, credential_salt);
    let version = self
      .dictionary
      .entry(key)
      .map_or(1, |leaf| leaf.version + 1);
    let before = self.state;
    let holder_signature = common::sign(
      holder,
      prehash(write_digest(before.delta, did, commitment, value, version)),
    );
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
    let (issuer_x, issuer_y) = public_key_to_fields(public_key(&self.issuer)).unwrap();
    (
      WriteCircuit {
        depth: DEPTH,
        witness: WriteWitness {
          credential,
          credential_salt,
          issuer_x,
          issuer_y,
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

fn synthesize<CS: ConstraintSystem<Fp>>(
  cs: &mut CS,
  circuit: &Circuit,
  before: State,
) -> Vec<AllocatedNum<Fp>> {
  let z = before
    .to_fields()
    .iter()
    .enumerate()
    .map(|(i, value)| {
      let allocated =
        AllocatedNum::alloc(cs.namespace(|| format!("state {i}")), || Ok(*value)).unwrap();
      allocated
        .inputize(cs.namespace(|| format!("public state {i}")))
        .unwrap();
      allocated
    })
    .collect::<Vec<_>>();
  let output = circuit.synthesize(cs, &z).unwrap();
  for (i, value) in output.iter().enumerate() {
    value
      .inputize(cs.namespace(|| format!("public output {i}")))
      .unwrap();
  }
  output
}

fn shape(circuit: &Circuit, before: State) -> R1CSShape<TomEngine> {
  let mut cs = ShapeCS::<TomEngine>::new();
  synthesize(&mut cs, circuit, before);
  cs.r1cs_shape().unwrap()
}

fn shape_digest(shape: &R1CSShape<TomEngine>) -> [u8; 32] {
  Sha256::digest(bincode::serde::encode_to_vec(shape, bincode::config::legacy()).unwrap()).into()
}

#[test]
fn mdoc_credentials_bind_their_claims_to_dictionary_state() {
  assert_eq!(MinimalMdocCredential::SCHEME_TAG, 2);
  let holder = signing_key(2);
  let did = Did([0x42; 32]);
  let mut deployment = Deployment::new(1);
  let issuer = public_key(&deployment.issuer);
  let claims = CredentialClaims {
    did,
    credential_key: public_key(&holder),
  };
  let (first, _, first_state) = deployment.step(&holder, did, E2eeKey([1; 32]), false);
  assert_eq!(
    MinimalMdocCredential::verify(&first.witness.credential, issuer).unwrap(),
    claims
  );
  let (later, later_before, later_state) = deployment.step(&holder, did, E2eeKey([2; 32]), false);
  assert_eq!(later_before, first_state);
  // The later credential carries no endorsement yet still exposes its certified pair.
  assert!(MinimalMdocCredential::verify(&later.witness.credential, issuer).is_err());
  assert_eq!(
    MinimalMdocCredential::claims(&later.witness.credential).unwrap(),
    claims
  );
  assert_eq!((first_state.entry_count, later_state.entry_count), (1, 1));
  assert_ne!(first_state.root, later_state.root);
  assert_eq!(later_state.root, deployment.dictionary.root());
  assert_eq!(
    deployment
      .dictionary
      .entry(DictKey::from_field(dict_key(did)))
      .unwrap()
      .version,
    2
  );
}

#[test]
fn first_later_and_foreign_mdoc_writes_share_one_shape() {
  let holder = signing_key(2);
  let did = Did([0x42; 32]);
  let mut deployment = Deployment::new(1);
  let (first, genesis, _) = deployment.step(&holder, did, E2eeKey([1; 32]), false);
  let (later, later_before, _) = deployment.step(&holder, did, E2eeKey([2; 32]), false);
  let mut forged_first = first.clone();
  forged_first.witness.credential = MinimalMdocCredential::unendorsed(CredentialClaims {
    did,
    credential_key: public_key(&holder),
  });
  let mut other_deployment = Deployment::new(4);
  let (other_first, other_genesis, _) =
    other_deployment.step(&signing_key(3), Did([0x53; 32]), E2eeKey([3; 32]), true);
  let digest = shape_digest(&shape(&first, genesis));
  for (label, circuit, before) in [
    ("unendorsed first", &forged_first, genesis),
    ("unendorsed later", &later, later_before),
    (
      "different issuer, holder, identifier, and salt",
      &other_first,
      other_genesis,
    ),
  ] {
    assert_eq!(shape_digest(&shape(circuit, before)), digest, "{label}");
  }
}

#[test]
fn tampered_mdoc_witnesses_fail_the_r1cs() {
  let holder = signing_key(2);
  let intruder = signing_key(3);
  let did = Did([0x42; 32]);
  let mut deployment = Deployment::new(1);
  let issuer = public_key(&deployment.issuer);
  let claims = CredentialClaims {
    did,
    credential_key: public_key(&holder),
  };
  let (first, genesis, first_state) = deployment.step(&holder, did, E2eeKey([1; 32]), false);
  let (later, later_before, later_state) = deployment.step(&holder, did, E2eeKey([2; 32]), false);

  let mut forged_first = first.clone();
  forged_first.witness.credential = MinimalMdocCredential::unendorsed(claims);
  assert!(MinimalMdocCredential::verify(&forged_first.witness.credential, issuer).is_err());

  let mut other_deployment = Deployment::new(4);
  let (other_first, other_genesis, other_state) =
    other_deployment.step(&intruder, Did([0x53; 32]), E2eeKey([3; 32]), true);

  let common_shape = shape(&first, genesis);
  let ck = R1CSShape::commitment_key(&[&common_shape], &[&*default_ck_hint()]).unwrap();
  let check = |label: &str, circuit: &Circuit, before: State, expected: Option<State>| {
    let mut cs = SatisfyingAssignment::<TomEngine>::new();
    let output = synthesize(&mut cs, circuit, before)
      .iter()
      .map(|value| value.get_value().unwrap())
      .collect::<Vec<_>>();
    let (instance, witness) = cs.r1cs_instance_and_witness(&common_shape, &ck).unwrap();
    let satisfaction = common_shape.is_sat(&ck, &instance, &witness);
    if let Some(after) = expected {
      assert!(satisfaction.is_ok(), "{label}: {satisfaction:?}");
      assert_eq!(output, after.to_fields(), "{label}");
    } else {
      assert!(
        satisfaction.is_err(),
        "{label} unexpectedly satisfied the R1CS"
      );
    }
  };
  check("first write", &first, genesis, Some(first_state));
  check("later write", &later, later_before, Some(later_state));
  check(
    "different claims",
    &other_first,
    other_genesis,
    Some(other_state),
  );
  check("forged first endorsement", &forged_first, genesis, None);

  let mut changed_salt = first.clone();
  changed_salt.witness.credential.random[0] ^= 1;
  assert!(MinimalMdocCredential::verify(&changed_salt.witness.credential, issuer).is_err());
  check("altered salt", &changed_salt, genesis, None);

  let mut changed_did_deployment = Deployment::new(1);
  let (mut changed_did, changed_did_genesis, _) =
    changed_did_deployment.step(&holder, Did([0x43; 32]), E2eeKey([1; 32]), false);
  changed_did.witness.credential.random = first.witness.credential.random;
  changed_did.witness.credential.issuer_signature = first.witness.credential.issuer_signature;
  assert!(MinimalMdocCredential::verify(&changed_did.witness.credential, issuer).is_err());
  check(
    "altered signed identifier",
    &changed_did,
    changed_did_genesis,
    None,
  );

  let rogue_issuer = signing_key(5);
  let mut wrong_issuer = first.clone();
  wrong_issuer.witness.credential = MinimalMdocCredential::issue(
    &rogue_issuer,
    did,
    public_key(&holder),
    first.witness.credential.random,
  )
  .unwrap();
  assert!(MinimalMdocCredential::verify(&wrong_issuer.witness.credential, issuer).is_err());
  check(
    "endorsement by another issuer",
    &wrong_issuer,
    genesis,
    None,
  );
  (wrong_issuer.witness.issuer_x, wrong_issuer.witness.issuer_y) =
    public_key_to_fields(public_key(&rogue_issuer)).unwrap();
  check("replaced configured issuer", &wrong_issuer, genesis, None);

  for (label, original, before) in [
    ("bad first holder signature", &first, genesis),
    ("bad later holder signature", &later, later_before),
  ] {
    let mut bad_holder = original.clone();
    bad_holder.witness.holder_signature = common::sign(&holder, [0x91; 32]);
    check(label, &bad_holder, before, None);
  }

  let mut repointed = later.clone();
  repointed.witness.credential =
    MinimalMdocCredential::issue(&deployment.issuer, did, public_key(&intruder), [7; 16]).unwrap();
  assert!(MinimalMdocCredential::verify(&repointed.witness.credential, issuer).is_ok());
  let (x, y) = public_key_to_fields(public_key(&intruder)).unwrap();
  repointed.witness.holder_signature = common::sign(
    &intruder,
    prehash(write_digest(
      later_before.delta,
      did,
      credential_key_commitment(x, y, repointed.witness.credential_salt),
      repointed.witness.new_value,
      2,
    )),
  );
  check(
    "later write repointed to a certified intruder key",
    &repointed,
    later_before,
    None,
  );
}

#[test]
#[ignore = "folds and compresses three large mdoc circuits; run explicitly in release mode"]
fn mdoc_three_writes_fold_compress_and_verify_the_native_dictionary_head() {
  let holder = signing_key(2);
  let second_holder = signing_key(3);
  let did = Did([0x42; 32]);
  let second_did = Did([0x53; 32]);
  let mut deployment = Deployment::new(1);
  let (first, genesis, first_state) = deployment.step(&holder, did, E2eeKey([1; 32]), true);
  let (later, later_before, later_state) = deployment.step(&holder, did, E2eeKey([2; 32]), false);
  let (third, third_before, final_state) =
    deployment.step(&second_holder, second_did, E2eeKey([3; 32]), true);
  assert_eq!(later_before, first_state);
  assert_eq!(third_before, later_state);
  assert_eq!(final_state.root, deployment.dictionary.root());
  assert_eq!(final_state.entry_count, deployment.dictionary.entry_count());
  assert_eq!(final_state.entry_count, 2);
  assert_eq!(
    deployment
      .dictionary
      .entry(DictKey::from_field(dict_key(did)))
      .unwrap()
      .version,
    2
  );
  assert_eq!(
    deployment
      .dictionary
      .entry(DictKey::from_field(dict_key(second_did)))
      .unwrap()
      .version,
    1
  );

  let pp = MdocPublicParams::setup(
    &first,
    &*TomIpaSpartan::ck_floor(),
    &*JerryIpaSpartan::ck_floor(),
  )
  .unwrap();
  let (pk, vk) = MdocCompressedProof::setup(&pp).unwrap();
  let mut recursive = MdocRecursiveProof::new(&pp, &first, &genesis.to_fields()).unwrap();
  for (index, (circuit, expected)) in [
    (&first, first_state),
    (&later, later_state),
    (&third, final_state),
  ]
  .into_iter()
  .enumerate()
  {
    recursive.prove_step(&pp, circuit).unwrap();
    assert_eq!(recursive.num_steps(), index + 1);
    assert_eq!(recursive.outputs(), expected.to_fields());
  }
  let recursive_output = recursive.verify(&pp, 3, &genesis.to_fields()).unwrap();
  assert_eq!(State::from_fields(&recursive_output).unwrap(), final_state);
  assert!(recursive.verify(&pp, 2, &genesis.to_fields()).is_err());
  let mut wrong_genesis = genesis;
  wrong_genesis.root += Fp::from(1);
  assert!(recursive
    .verify(&pp, 3, &wrong_genesis.to_fields())
    .is_err());

  let compressed = MdocCompressedProof::prove(&pp, &pk, &recursive).unwrap();
  let verified_output = compressed.verify(&vk, 3, &genesis.to_fields()).unwrap();
  assert_eq!(verified_output, recursive_output);
  let verified_state = State::from_fields(&verified_output).unwrap();
  assert_eq!(verified_state, final_state);
  assert_eq!(verified_state.root, deployment.dictionary.root());
  assert_eq!(
    verified_state.entry_count,
    deployment.dictionary.entry_count()
  );

  let accepts_head = |steps: usize, initial: State, claimed_final: State| {
    compressed
      .verify(&vk, steps, &initial.to_fields())
      .map(|output| output == claimed_final.to_fields())
      .unwrap_or(false)
  };
  for steps in [0, 2, 4] {
    assert!(!accepts_head(steps, genesis, final_state));
  }
  assert!(!accepts_head(3, wrong_genesis, final_state));
  let mut wrong_deployment = genesis;
  wrong_deployment.delta += Fp::from(1);
  assert!(!accepts_head(3, wrong_deployment, final_state));
  let mut wrong_final = final_state;
  wrong_final.root += Fp::from(1);
  assert!(!accepts_head(3, genesis, wrong_final));
  wrong_final = final_state;
  wrong_final.entry_count += 1;
  assert!(!accepts_head(3, genesis, wrong_final));
  wrong_final = final_state;
  wrong_final.history_hash += Fp::from(1);
  assert!(!accepts_head(3, genesis, wrong_final));
}

#[test]
fn isomdl_issued_mdoc_matches_the_circuit_encoding() {
  use crate::mdoc_fixture::{issue, Issued};
  use isomdl::definitions::device_key::cose_key::EC2Curve;
  use p256::ecdsa::{signature::Signer, Signature};
  let holder = signing_key(2);
  let did = Did([0x42; 32]);
  let credential_key = public_key(&holder);
  let mut deployment = Deployment::new(1);
  let issuer = public_key(&deployment.issuer);

  let Issued {
    signed_payload,
    issued_item,
    mso_bytes,
    digest_id,
    random,
  } = issue(did, EC2Curve::P256, &credential_key.x, &credential_key.y);
  // Sign the isomdl Sig_structure with the deployment issuer key, as `Mdoc::issue` would.
  let signature: Signature = deployment.issuer.try_sign(&signed_payload).unwrap();
  let signature_bytes = signature.to_bytes();
  let credential = MinimalMdocCredential {
    did,
    credential_key,
    random,
    digest_id,
    validity: ValidityDates::fixed(),
    issuer_signature: P256Signature {
      r: signature_bytes[..32].try_into().unwrap(),
      s: signature_bytes[32..].try_into().unwrap(),
    },
  };

  assert_eq!(credential.issuer_signed_item_bytes(), issued_item);
  assert_eq!(credential.mso_bytes(), mso_bytes);
  assert_eq!(credential.signature_structure(), signed_payload);
  assert_eq!(
    MinimalMdocCredential::verify(&credential, issuer).unwrap(),
    CredentialClaims {
      did,
      credential_key
    }
  );

  let (circuit, genesis, state) =
    deployment.step_with_credential(&holder, did, E2eeKey([1; 32]), false, credential);
  let common_shape = shape(&circuit, genesis);
  let ck = R1CSShape::commitment_key(&[&common_shape], &[&*default_ck_hint()]).unwrap();
  let mut cs = SatisfyingAssignment::<TomEngine>::new();
  let output = synthesize(&mut cs, &circuit, genesis)
    .iter()
    .map(|value| value.get_value().unwrap())
    .collect::<Vec<_>>();
  let (instance, witness) = cs.r1cs_instance_and_witness(&common_shape, &ck).unwrap();
  assert!(common_shape.is_sat(&ck, &instance, &witness).is_ok());
  assert_eq!(output, state.to_fields());
}
