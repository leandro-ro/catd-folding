//! End-to-end tests for CATD deployments and writes.

use crate::common::{public_key, sign, Deployment};
use auth_dict_via_folding::{
  credential::{poseidon_ecdsa::PoseidonEcdsaCredential, CredentialClaims},
  head::VerifiedHead,
  holder,
  lookup::LookupResult,
  operator::WriteRequest,
  types::{AuthDictError, Did, E2eeKey},
};
use p256::ecdsa::SigningKey;
use rand_core::OsRng;

#[test]
fn parameters_rederive_and_stay_consistent() {
  let deployment = Deployment::new();
  deployment.parameters.validate().unwrap();
  // Validation is idempotent, and another nonce is another deployment.
  deployment.parameters.validate().unwrap();
  let other = Deployment::with_nonce([9; 32]);
  assert_ne!(other.parameters.delta(), deployment.parameters.delta());
}

#[test]
#[ignore = "folds a real Nova step; run in release mode"]
fn a_first_write_requires_credential_and_signature() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  let did = Did([0x41; 32]);

  // Without the issuer's endorsement the operator rejects before folding.
  let mut request = deployment.request(&deployment.operator, &holder, did, E2eeKey([0x51; 32]));
  request.credential = None;
  assert_eq!(
    deployment.operator.write(request, false),
    Err(AuthDictError::MalformedCredential)
  );

  // A signature made for one value does not authorize another.
  let mut request = deployment.request(&deployment.operator, &holder, did, E2eeKey([0x52; 32]));
  request.holder_signature = sign(&holder, [0x60; 32]);
  assert!(deployment.operator.write(request, false).is_err());
  assert_eq!(deployment.operator.state().entry_count, 0);

  // With both, the write folds and the entry exists at version 1.
  deployment.write(&holder, did, E2eeKey([0x51; 32]), false);
  assert!(matches!(
    deployment.operator.lookup(did).unwrap(),
    LookupResult::Present { version: 1, .. }
  ));
}

#[test]
#[ignore = "folds real Nova steps; run in release mode"]
fn later_writes_increment_the_version() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  let did = Did([0x41; 32]);

  deployment.write(&holder, did, E2eeKey([1; 32]), false);
  let (changed_salt, _) = holder::authorize::<PoseidonEcdsaCredential>(
    &holder,
    deployment.parameters.delta(),
    CredentialClaims {
      did,
      credential_key: public_key(holder.verifying_key()),
    },
    None,
    [7; 16],
    E2eeKey([2; 32]),
    2,
  )
  .unwrap();
  let before = deployment.operator.state();
  assert_eq!(
    deployment.operator.write(changed_salt, false),
    Err(AuthDictError::InvalidSignature)
  );
  assert_eq!(deployment.operator.state(), before);
  deployment.write(&holder, did, E2eeKey([2; 32]), false);

  assert!(matches!(
    deployment.operator.lookup(did).unwrap(),
    LookupResult::Present {
      e2ee_key,
      version: 2,
      ..
    } if e2ee_key == E2eeKey([2; 32])
  ));
  // A later write registers no identifier, and an unwritten identifier opens absent.
  assert_eq!(deployment.operator.state().entry_count, 1);
  assert_eq!(
    deployment.operator.lookup(Did([0x71; 32])).unwrap(),
    LookupResult::Absent
  );
}

#[test]
#[ignore = "folds real Nova steps; run in release mode"]
fn a_checkpoint_extends_the_last_accepted_one() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  let did = Did([0x41; 32]);
  let genesis = VerifiedHead::genesis(&deployment.parameters).unwrap();

  // An unpublished write produces no checkpoint.
  deployment.write(&holder, did, E2eeKey([1; 32]), false);
  assert!(deployment.operator.publish_checkpoint().is_err());

  // The published write's head extends genesis directly over the unpublished write.
  deployment.write(&holder, did, E2eeKey([2; 32]), true);
  let first = deployment
    .operator
    .publish_checkpoint()
    .unwrap()
    .verify_extension(&deployment.parameters, &genesis)
    .unwrap();
  assert_eq!(first.steps, 2);

  // A state after an unpublished write is not a valid next checkpoint.
  deployment.write(&holder, did, E2eeKey([3; 32]), false);
  assert!(deployment.operator.publish_checkpoint().is_err());
  let mid = deployment.operator.verify_recursive_state().unwrap();
  assert_eq!(mid.check_extension(&first), Err(AuthDictError::InvalidHead));

  // The next published write extends the last accepted checkpoint, skipping the middle state.
  deployment.write(&holder, did, E2eeKey([4; 32]), true);
  let second = deployment
    .operator
    .publish_checkpoint()
    .unwrap()
    .verify_extension(&deployment.parameters, &first)
    .unwrap();
  assert_eq!(second.steps, 4);

  // Equal or shrinking step counts are not extensions.
  assert!(second.check_extension(&second).is_err());
  assert!(first.check_extension(&second).is_err());
}

#[test]
#[ignore = "folds real Nova steps; run in release mode"]
fn a_fork_verifies_but_extends_only_genesis() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  let genesis = VerifiedHead::genesis(&deployment.parameters).unwrap();

  deployment.write(&holder, Did([0x41; 32]), E2eeKey([1; 32]), true);
  let accepted = deployment
    .operator
    .publish_checkpoint()
    .unwrap()
    .verify_extension(&deployment.parameters, &genesis)
    .unwrap();

  // A second operator folds an independent history on the same deployment: its head verifies,
  // but it continues genesis, not the accepted checkpoint.
  let mut fork = deployment.fork();
  let request = deployment.request(&fork, &holder, Did([0x55; 32]), E2eeKey([0x77; 32]));
  fork.write(request, true).unwrap();
  let head = fork
    .publish_checkpoint()
    .unwrap()
    .verify(&deployment.parameters)
    .unwrap();
  assert_eq!(
    head.check_extension(&accepted),
    Err(AuthDictError::InvalidHead)
  );
  head.check_extension(&genesis).unwrap();
}

#[test]
#[ignore = "folds a real Nova step; run in release mode"]
fn a_head_does_not_cross_deployments() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  deployment.write(&holder, Did([0x41; 32]), E2eeKey([1; 32]), true);
  let head = deployment.operator.publish_checkpoint().unwrap();

  let other = Deployment::with_nonce([9; 32]);
  assert_ne!(other.parameters.delta(), deployment.parameters.delta());
  assert!(head.verify(&other.parameters).is_err());
}

#[test]
#[ignore = "folds a real Nova step; run in release mode"]
fn an_entry_is_not_seized_by_a_second_credential() {
  let mut deployment = Deployment::new();
  let holder = SigningKey::random(&mut OsRng);
  let intruder = SigningKey::random(&mut OsRng);
  let did = Did([0x41; 32]);
  deployment.write(&holder, did, E2eeKey([1; 32]), false);

  // The issuer certifies the same identifier for a second key. The entry pins the first one, and
  // no later write reads a credential, so the second one installs nothing.
  let seized = CredentialClaims {
    did,
    credential_key: public_key(intruder.verifying_key()),
  };
  let state = deployment.operator.state();
  let credential_salt = [did.0[0]; 16];
  let digest = deployment
    .operator
    .write_prehash(seized, credential_salt, E2eeKey([2; 32]))
    .unwrap();
  assert!(deployment
    .operator
    .write(
      WriteRequest {
        claims: seized,
        credential: Some(PoseidonEcdsaCredential::issue(
          &deployment.issuer,
          did,
          seized.credential_key,
        )),
        credential_salt,
        new_key: E2eeKey([2; 32]),
        holder_signature: sign(&intruder, digest),
      },
      false,
    )
    .is_err());
  assert_eq!(deployment.operator.state(), state);
}

#[test]
#[ignore = "folds a real Nova step; run in release mode"]
fn a_holder_confirms_its_write_against_an_accepted_checkpoint() {
  let mut deployment = Deployment::new();
  let holder_key = SigningKey::random(&mut OsRng);
  let did = Did([0x41; 32]);
  let claims = CredentialClaims {
    did,
    credential_key: public_key(holder_key.verifying_key()),
  };

  // Authorization produces the request for the server and the record the holder retains.
  let (request, record) = holder::authorize::<PoseidonEcdsaCredential>(
    &holder_key,
    deployment.parameters.delta(),
    claims,
    Some(PoseidonEcdsaCredential::issue(
      &deployment.issuer,
      did,
      claims.credential_key,
    )),
    [7; 16],
    E2eeKey([1; 32]),
    1,
  )
  .unwrap();
  deployment.operator.write(request, true).unwrap();

  let genesis = VerifiedHead::genesis(&deployment.parameters).unwrap();
  let checkpoint = deployment
    .operator
    .publish_checkpoint()
    .unwrap()
    .verify_extension(&deployment.parameters, &genesis)
    .unwrap();
  let proof = deployment.operator.lookup_proof(did).unwrap();
  holder::confirm_write(&checkpoint, &record, &proof).unwrap();

  // A record that does not match the proven leaf is not a confirmation.
  let mut stale = record;
  stale.version = 2;
  assert_eq!(
    holder::confirm_write(&checkpoint, &stale, &proof),
    Err(AuthDictError::Unconfirmed)
  );
}
