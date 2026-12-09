#![cfg(feature = "gpu")]
//! Execution-policy changes must preserve the deployment and the proof's meaning.

use std::sync::Arc;

use auth_dict_via_folding::{
  credential::{
    mdoc::MinimalMdocCredential, poseidon_ecdsa::PoseidonEcdsaCredential, CredentialClaims,
    CredentialScheme,
  },
  head::VerifiedHead,
  lookup::LookupResult,
  nova::{JerryEngine, ProverExecution, SystemConfig, SystemParameters, TomEngine},
  operator::{Operator, WriteRequest},
  types::{AuthDictError, Did, E2eeKey},
};
use bincode::{
  config,
  serde::{decode_from_slice, encode_to_vec},
};
use halo2curves::secp256r1::Fp;
use nova_snark::{
  nova::{PublicParams, RecursiveSNARK},
  traits::{circuit::NonTrivialCircuit, snark::default_ck_hint},
};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

use crate::common::{public_key, sign};

fn mode_continuity_with_execution<C: CredentialScheme>(
  starts_gpu: bool,
  issue: impl Fn(&SigningKey, CredentialClaims) -> C::Credential,
  gpu: ProverExecution,
) {
  let issuer = SigningKey::from_slice(&[1; 32]).unwrap();
  let holder = SigningKey::from_slice(&[2; 32]).unwrap();
  let parameters = Arc::new(
    SystemParameters::<C>::setup(
      SystemConfig {
        tree_depth: 2,
        nonce: [19; 32],
      },
      public_key(issuer.verifying_key()),
    )
    .unwrap(),
  );
  let parameter_bytes =
    || Sha256::digest(encode_to_vec(parameters.public_params(), config::legacy()).unwrap());
  let original_params = parameter_bytes();
  let original_digests = (
    parameters.delta(),
    parameters.parameter_digest(),
    parameters.verifier_key_digest(),
  );
  let gpu_threads = gpu.threads().unwrap();
  let mut operator = Operator::new(parameters.clone()).unwrap();
  assert!(!operator.prover_execution().gpu_device().is_some());
  assert_eq!(operator.prover_execution().threads(), None);

  let mut background = None;
  let mut snapshot_state = None;
  for index in 0..3 {
    let use_gpu = starts_gpu ^ (index == 1);
    operator.set_prover_execution(if use_gpu {
      gpu.clone()
    } else {
      ProverExecution::normal()
    });
    assert_eq!(operator.prover_execution().gpu_device().is_some(), use_gpu);
    assert_eq!(
      operator.prover_execution().threads(),
      use_gpu.then_some(gpu_threads)
    );
    let claims = CredentialClaims {
      did: Did([if index == 2 { 0x53 } else { 0x42 }; 32]),
      credential_key: public_key(holder.verifying_key()),
    };
    let new_key = E2eeKey([index + 1; 32]);
    let credential_salt = [claims.did.0[0]; 16];
    let request = WriteRequest {
      claims,
      credential: (index != 1).then(|| issue(&issuer, claims)),
      credential_salt,
      new_key,
      holder_signature: sign(
        &holder,
        operator
          .write_prehash(claims, credential_salt, new_key)
          .unwrap(),
      ),
    };
    if index == 0 {
      let before = operator.state();
      let mut invalid = request.clone();
      invalid.credential = None;
      assert_eq!(
        operator.write(invalid, false),
        Err(AuthDictError::MalformedCredential)
      );
      let mut invalid = request.clone();
      invalid.holder_signature = sign(&holder, [99; 32]);
      assert_eq!(
        operator.write(invalid, false),
        Err(AuthDictError::InvalidSignature)
      );
      assert_eq!(operator.state(), before);
    }
    operator.write(request, index != 0).unwrap();
    // Exercise the verifier's explicit Normal context even when its caller uses CUDA.
    let verified = gpu.run(|| operator.verify_recursive_state()).unwrap();
    assert_eq!(verified.steps, usize::from(index) + 1);
    assert_eq!(verified.root, operator.state().root);
    if index == 0 {
      assert!(operator.publish_checkpoint().is_err());
    } else if index == 1 {
      snapshot_state = Some(operator.state());
      background = Some(operator.publish_checkpoint_in_background().unwrap());
    }
  }

  let snapshot = background.unwrap().join().unwrap().unwrap();
  assert_eq!(snapshot.state, snapshot_state.unwrap());
  assert_eq!(snapshot.steps, 2);
  let genesis = VerifiedHead::genesis(&parameters).unwrap();
  let accepted_snapshot = gpu
    .run(|| snapshot.verify_extension(&parameters, &genesis))
    .unwrap();
  let mut current = operator.publish_checkpoint().unwrap();
  let accepted = gpu
    .run(|| current.verify_extension(&parameters, &accepted_snapshot))
    .unwrap();
  assert_eq!(accepted.steps, 3);
  assert_eq!(accepted.root, operator.state().root);
  assert_eq!(accepted.entry_count, 2);
  assert!(matches!(
    operator.lookup(Did([0x42; 32])).unwrap(),
    LookupResult::Present { version: 2, .. }
  ));
  assert!(matches!(
    operator.lookup(Did([0x53; 32])).unwrap(),
    LookupResult::Present { version: 1, .. }
  ));
  assert_eq!(
    operator.lookup(Did([0x71; 32])).unwrap(),
    LookupResult::Absent
  );

  let valid_state = current.state;
  current.state.root += Fp::from(1);
  assert!(current.verify(&parameters).is_err());
  current.state = valid_state;
  current.verify(&parameters).unwrap();
  operator.set_prover_execution(ProverExecution::normal());
  assert!(!operator.prover_execution().gpu_device().is_some());
  assert_eq!(operator.verify_recursive_state().unwrap(), accepted);
  assert_eq!(parameter_bytes(), original_params);
  assert_eq!(
    (
      parameters.delta(),
      parameters.parameter_digest(),
      parameters.verifier_key_digest()
    ),
    original_digests
  );
}

#[cfg(feature = "gpu")]
#[test]
#[ignore = "requires a CUDA GPU; folds and verifies real Nova proofs in both modes"]
fn gpu_custom_mode_switching_preserves_proofs() {
  for starts_gpu in [false, true] {
    mode_continuity_with_execution::<PoseidonEcdsaCredential>(
      starts_gpu,
      |issuer, claims| PoseidonEcdsaCredential::issue(issuer, claims.did, claims.credential_key),
      ProverExecution::cuda(16, 0).unwrap(),
    );
  }
}

#[cfg(feature = "gpu")]
#[test]
#[ignore = "requires a CUDA GPU; folds and verifies real mdoc Nova proofs in both modes"]
fn gpu_mdoc_mode_switching_preserves_proofs() {
  for starts_gpu in [false, true] {
    mode_continuity_with_execution::<MinimalMdocCredential>(
      starts_gpu,
      |issuer, claims| {
        MinimalMdocCredential::issue(issuer, claims.did, claims.credential_key, [23; 16]).unwrap()
      },
      ProverExecution::cuda(16, 0).unwrap(),
    );
  }
}

#[test]
#[ignore = "folds real Nova steps and serializes the recursive proof; run in release mode"]
fn gpu_recursive_proof_roundtrip_continues_in_normal_mode() {
  type Circuit = NonTrivialCircuit<Fp>;
  type Proof = RecursiveSNARK<TomEngine, JerryEngine, Circuit>;
  let circuit = Circuit::new(16_384);
  let parameters = PublicParams::setup(&circuit, &*default_ck_hint(), &*default_ck_hint()).unwrap();
  let genesis = [Fp::from(2)];
  let gpu = ProverExecution::cuda(24, 0).unwrap();
  let proof = gpu.run(|| {
    let mut proof = Proof::new(&parameters, &circuit, &genesis).unwrap();
    proof.prove_step(&parameters, &circuit).unwrap();
    proof.prove_step(&parameters, &circuit).unwrap();
    proof
  });
  let bytes = encode_to_vec(&proof, config::legacy()).unwrap();
  let (mut restored, consumed): (Proof, _) = decode_from_slice(&bytes, config::legacy()).unwrap();
  assert_eq!(consumed, bytes.len());
  assert_eq!(encode_to_vec(&restored, config::legacy()).unwrap(), bytes);
  ProverExecution::normal().run(|| {
    assert_eq!(
      restored.verify(&parameters, 2, &genesis).unwrap(),
      proof.outputs()
    );
    restored.prove_step(&parameters, &circuit).unwrap();
    assert_eq!(
      restored.verify(&parameters, 3, &genesis).unwrap(),
      restored.outputs()
    );
    assert!(restored.verify(&parameters, 2, &genesis).is_err());
    assert!(restored.verify(&parameters, 3, &[Fp::from(3)]).is_err());
  });
}
