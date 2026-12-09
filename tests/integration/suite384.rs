use auth_dict_via_folding::suite384::{
  credential::{
    mdoc::{MinimalMdocCredential, ValidityDates},
    CredentialClaims, CredentialScheme, DefaultCredential,
  },
  head::VerifiedHead,
  holder,
  lookup::{verify_lookup, LookupResult},
  nova::{ProverExecution, SystemConfig, SystemParameters},
  operator::Operator,
  types::{Did, E2eeKey, PublicKey},
};
use p384::ecdsa::{signature::Signer, Signature, SigningKey};
use std::sync::Arc;

fn holder_to_client<C: CredentialScheme>(
  execution: ProverExecution,
  issue: impl FnOnce(&SigningKey, Did, PublicKey) -> C::Credential,
) {
  let issuer = SigningKey::from_slice(&[0x41; 48]).unwrap();
  let holder_key = SigningKey::from_slice(&[0x42; 48]).unwrap();
  let params = Arc::new(
    SystemParameters::<C>::setup(
      SystemConfig {
        tree_depth: 2,
        nonce: [5; 32],
      },
      issuer.verifying_key().into(),
    )
    .unwrap(),
  );
  params.validate().unwrap();
  let genesis = VerifiedHead::genesis(&params).unwrap();
  let mut operator = Operator::new(params.clone()).unwrap();
  operator.set_prover_execution(execution);
  let did = Did([0x42; 32]);
  let claims = CredentialClaims {
    did,
    credential_key: holder_key.verifying_key().into(),
  };
  let credential = issue(&issuer, did, claims.credential_key);
  assert_eq!(C::verify(&credential, params.issuer()).unwrap(), claims);
  let authorize = |version, credential| {
    holder::authorize::<C>(
      &holder_key,
      params.delta(),
      claims,
      credential,
      [3; 16],
      E2eeKey([version as u8; 32]),
      version,
    )
    .unwrap()
  };
  let (first, original) = authorize(1, Some(credential));
  operator.write(first, false).unwrap();
  let (repeat, latest) = authorize(2, None);
  operator.write(repeat, true).unwrap();
  let head = operator.publish_checkpoint().unwrap();
  let checkpoint = head.verify_extension(&params, &genesis).unwrap();
  assert_eq!((checkpoint.steps, checkpoint.entry_count), (2, 1));
  let present = operator.lookup_proof(did).unwrap();
  holder::confirm_write(&checkpoint, &latest, &present).unwrap();
  assert!(holder::confirm_write(&checkpoint, &original, &present).is_err());
  let missing = Did([9; 32]);
  let absent = operator.lookup_proof(missing).unwrap();
  assert_eq!(
    verify_lookup(checkpoint.root, 2, missing, &absent).unwrap(),
    LookupResult::Absent
  );
}

#[test]
#[ignore = "folds two real writes and compresses the checkpoint; run in release mode"]
fn custom_holder_to_client() {
  holder_to_client::<DefaultCredential>(ProverExecution::normal(), DefaultCredential::issue);
}

fn independent_mdoc(issuer: &SigningKey, did: Did, key: PublicKey) -> MinimalMdocCredential {
  use isomdl::definitions::device_key::cose_key::EC2Curve;
  let fixture = crate::mdoc_fixture::issue(did, EC2Curve::P384, &key.x, &key.y);
  let signature: Signature = issuer.sign(&fixture.signed_payload);
  let credential = MinimalMdocCredential {
    did,
    credential_key: key,
    random: fixture.random,
    digest_id: fixture.digest_id,
    validity: ValidityDates::fixed(),
    issuer_signature: signature.into(),
  };
  assert_eq!(credential.issuer_signed_item_bytes(), fixture.issued_item);
  assert_eq!(credential.mso_bytes(), fixture.mso_bytes);
  assert_eq!(credential.signature_structure(), fixture.signed_payload);
  credential
}

#[test]
fn isomdl_es384_fixture_verifies() {
  use auth_dict_via_folding::suite384::encoding::public_key_to_fields;
  use nova_snark::frontend::{
    num::AllocatedNum, test_cs::TestConstraintSystem, Boolean, ConstraintSystem,
  };

  let issuer = SigningKey::from_slice(&[1; 48]).unwrap();
  let holder = SigningKey::from_slice(&[2; 48]).unwrap();
  let mut credential = independent_mdoc(&issuer, Did([3; 32]), holder.verifying_key().into());
  let public = issuer.verifying_key().into();
  MinimalMdocCredential::verify(&credential, public).unwrap();
  // Change the signed item while retaining the genuine signature and public key.
  credential.did.0[31] ^= 1;
  assert!(MinimalMdocCredential::verify(&credential, public).is_err());
  let (x, y) = public_key_to_fields(public).unwrap();
  let mut cs = TestConstraintSystem::new();
  let x = AllocatedNum::alloc_infallible(cs.namespace(|| "issuer x"), || x);
  let y = AllocatedNum::alloc_infallible(cs.namespace(|| "issuer y"), || y);
  MinimalMdocCredential::synthesize(&mut cs, &credential, &x, &y, &Boolean::constant(true))
    .unwrap();
  assert!(!cs.is_satisfied());
}

#[test]
#[ignore = "folds two ES384 mdoc writes and compresses the checkpoint; run in release mode"]
fn mdoc_holder_to_client() {
  holder_to_client::<MinimalMdocCredential>(ProverExecution::normal(), independent_mdoc);
}

#[test]
fn lookup_openings_only_verify_under_their_own_suite() {
  use auth_dict_via_folding::{suite256, suite384};
  use bincode::{
    config,
    serde::{decode_from_slice, encode_to_vec},
  };
  let wire = config::legacy().with_limit::<65536>();
  let did = Did([0xa5; 32]);
  macro_rules! opening {
    ($suite:ident) => {{
      use $suite::{
        commitment::{DictKey, DictTree},
        hash::dict_key,
        lookup::LookupProof,
      };
      let mut tree = DictTree::new(4).unwrap();
      let key = DictKey::from_field(dict_key(did));
      tree.write(key, 1u64.into(), E2eeKey([4; 32])).unwrap();
      let opening = LookupProof::Present(tree.membership(key).unwrap());
      (tree.root(), encode_to_vec(opening, wire).unwrap())
    }};
  }
  let (r256, p256) = opening!(suite256);
  let (r384, p384) = opening!(suite384);
  macro_rules! accepts {
    ($suite:ident,$root:expr,$proof:expr) => {{
      decode_from_slice::<$suite::lookup::LookupProof, _>(&$proof, wire).is_ok_and(
        |(proof, read)| {
          read == $proof.len() && $suite::lookup::verify_lookup($root, 4, did, &proof).is_ok()
        },
      )
    }};
  }
  assert!(accepts!(suite256, r256, p256));
  assert!(accepts!(suite384, r384, p384));
  assert!(!accepts!(suite256, r256, p384));
  assert!(!accepts!(suite384, r384, p256));
}

#[cfg(feature = "gpu")]
#[test]
#[ignore = "requires CUDA; folds and compresses a P-384 checkpoint and verifies on CPU"]
fn gpu_execution_384_custom() {
  holder_to_client::<DefaultCredential>(
    ProverExecution::cuda(12, 0).unwrap(),
    DefaultCredential::issue,
  );
}

#[cfg(feature = "gpu")]
#[test]
#[ignore = "requires CUDA; folds and compresses an ES384 mdoc checkpoint and verifies on CPU"]
fn gpu_execution_384_mdoc() {
  holder_to_client::<MinimalMdocCredential>(
    ProverExecution::cuda(12, 0).unwrap(),
    independent_mdoc,
  );
}
