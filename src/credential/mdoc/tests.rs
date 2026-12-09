use super::super::super::profile::ecdsa::{signature::Verifier, Signature, SigningKey};
use super::super::super::profile::{
  issuer_signature_hash_circuit, order_bytes, Fp, IssuerSignatureHash, COSE_CURVE, FIELD_BYTES,
};
use ciborium::value::Value;
use nova_snark::frontend::{
  gadgets::sha256::sha256, num::AllocatedNum, test_cs::TestConstraintSystem, ConstraintSystem,
};
use sha2::{Digest, Sha256};

use super::super::super::{
  credential::CredentialScheme,
  encoding::public_key_to_fields,
  types::{Did, PublicKey},
};

use super::{
  cbor::{item, mso, signature_structure, CircuitByte},
  scheme::{alloc_bytes, field_bytes, hash_bytes},
  MinimalMdocCredential,
};

fn encode(value: Value) -> Vec<u8> {
  let mut bytes = Vec::new();
  ciborium::into_writer(&value, &mut bytes).unwrap();
  bytes
}

fn text(value: &str) -> Value {
  Value::Text(value.to_owned())
}

fn bytes(value: &[u8]) -> Value {
  Value::Bytes(value.to_vec())
}

fn map(values: Vec<(&str, Value)>) -> Value {
  Value::Map(values.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn fixture() -> (SigningKey, MinimalMdocCredential) {
  let issuer = SigningKey::from_slice(&[1; FIELD_BYTES]).unwrap();
  let holder = SigningKey::from_slice(&[2; FIELD_BYTES]).unwrap();
  let key = PublicKey::from(holder.verifying_key());
  let credential = MinimalMdocCredential::issue(
    &issuer,
    Did(std::array::from_fn(|i| i as u8)),
    key,
    [0xa5; 16],
  )
  .unwrap();
  (issuer, credential)
}

#[test]
fn mdoc_wire_matches_independent_cbor_encoding_and_cose_signature() {
  let (issuer, credential) = fixture();
  let raw_item = encode(map(vec![
    ("digestID", Value::Integer(credential.digest_id.into())),
    ("random", bytes(&credential.random)),
    ("elementIdentifier", text("identifier")),
    ("elementValue", bytes(&credential.did.0)),
  ]));
  let tagged_item = encode(Value::Tag(24, Box::new(bytes(&raw_item))));
  assert_eq!(credential.issuer_signed_item_bytes(), tagged_item);
  let digest = Sha256::digest(&tagged_item);
  let device_key = Value::Map(vec![
    (Value::Integer(1.into()), Value::Integer(2.into())),
    (
      Value::Integer((-1).into()),
      Value::Integer((COSE_CURVE as u64).into()),
    ),
    (
      Value::Integer((-2).into()),
      bytes(&credential.credential_key.x),
    ),
    (
      Value::Integer((-3).into()),
      bytes(&credential.credential_key.y),
    ),
  ]);
  let date = |s| Value::Tag(0, Box::new(text(s)));
  let mso = encode(map(vec![
    ("version", text("1.0")),
    ("digestAlgorithm", text("SHA-256")),
    (
      "valueDigests",
      map(vec![(
        "org.example.authdict",
        Value::Map(vec![(
          Value::Integer(credential.digest_id.into()),
          bytes(&digest),
        )]),
      )]),
    ),
    ("deviceKeyInfo", map(vec![("deviceKey", device_key)])),
    ("docType", text("org.example.authdict.1")),
    (
      "validityInfo",
      map(vec![
        (
          "signed",
          date(std::str::from_utf8(&credential.validity.signed).unwrap()),
        ),
        (
          "validFrom",
          date(std::str::from_utf8(&credential.validity.valid_from).unwrap()),
        ),
        (
          "validUntil",
          date(std::str::from_utf8(&credential.validity.valid_until).unwrap()),
        ),
      ]),
    ),
  ]));
  assert_eq!(credential.mso_bytes(), mso);
  let payload = encode(Value::Tag(24, Box::new(bytes(&mso))));
  let protected = encode(Value::Map(vec![(
    Value::Integer(1.into()),
    Value::Integer((if FIELD_BYTES == 32 { -7 } else { -35 }).into()),
  )]));
  let signed = encode(Value::Array(vec![
    text("Signature1"),
    bytes(&protected),
    bytes(&[]),
    bytes(&payload),
  ]));
  assert_eq!(credential.signature_structure(), signed);
  let signature = credential.issuer_signature.signature().unwrap();
  issuer.verifying_key().verify(&signed, &signature).unwrap();
  assert_eq!(
    credential.issuer_auth(),
    encode(Value::Array(vec![
      bytes(&protected),
      Value::Map(vec![]),
      bytes(&payload),
      bytes(&signature.to_bytes()),
    ]))
  );
  let decoded: Value = ciborium::from_reader(credential.issuer_auth().as_slice()).unwrap();
  let fields = decoded.as_array().unwrap();
  let reconstructed = encode(Value::Array(vec![
    text("Signature1"),
    fields[0].clone(),
    bytes(&[]),
    fields[2].clone(),
  ]));
  let decoded_signature = Signature::from_slice(fields[3].as_bytes().unwrap()).unwrap();
  issuer
    .verifying_key()
    .verify(&reconstructed, &decoded_signature)
    .unwrap();
  assert!(issuer.verifying_key().verify(&mso, &signature).is_err());
  assert!(issuer.verifying_key().verify(&payload, &signature).is_err());
  assert_ne!(Sha256::digest(raw_item), digest);
}

#[test]
fn malformed_signature_scalars_and_device_keys_are_rejected() {
  let (issuer, credential) = fixture();
  let issuer = PublicKey::from(issuer.verifying_key());
  let order = order_bytes();
  for scalar in [[0; FIELD_BYTES], order, [0xff; FIELD_BYTES]] {
    let mut bad = credential.clone();
    bad.issuer_signature.r = scalar;
    assert!(MinimalMdocCredential::verify(&bad, issuer).is_err());
    bad = credential.clone();
    bad.issuer_signature.s = scalar;
    assert!(MinimalMdocCredential::verify(&bad, issuer).is_err());
  }
  for coordinate in [[0; FIELD_BYTES], [0xff; FIELD_BYTES]] {
    let mut bad = credential.clone();
    bad.credential_key = PublicKey {
      x: coordinate,
      y: coordinate,
    };
    assert!(MinimalMdocCredential::claims(&bad).is_err());
    assert!(MinimalMdocCredential::verify(&bad, issuer).is_err());
  }
}

fn values(bytes: &[CircuitByte]) -> Vec<u8> {
  bytes
    .iter()
    .map(|byte| {
      byte.iter().fold(0u8, |acc, bit| {
        (acc << 1) | u8::from(bit.get_value().unwrap())
      })
    })
    .collect()
}

#[test]
fn allocated_sha_inputs_and_digests_match_native_bytes() {
  let (_, credential) = fixture();
  let mut cs = TestConstraintSystem::<Fp>::new();
  let random = alloc_bytes(cs.namespace(|| "random"), &credential.random).unwrap();
  let digest_id = alloc_bytes(
    cs.namespace(|| "digestID"),
    &credential.digest_id.to_be_bytes(),
  )
  .unwrap();
  let did = alloc_bytes(cs.namespace(|| "did"), &credential.did.0).unwrap();
  let item = item(&random, &did, &digest_id);
  assert_eq!(values(&item), credential.issuer_signed_item_bytes());
  let item_digest = hash_bytes(cs.namespace(|| "item hash"), &item, sha256).unwrap();
  assert_eq!(
    values(&item_digest),
    Sha256::digest(credential.issuer_signed_item_bytes()).to_vec()
  );
  let (x, y) = public_key_to_fields(credential.credential_key).unwrap();
  let x = AllocatedNum::alloc(cs.namespace(|| "x"), || Ok(x)).unwrap();
  let y = AllocatedNum::alloc(cs.namespace(|| "y"), || Ok(y)).unwrap();
  let x_bytes = field_bytes(cs.namespace(|| "x bytes"), &x).unwrap();
  let y_bytes = field_bytes(cs.namespace(|| "y bytes"), &y).unwrap();
  assert_eq!(values(&x_bytes), credential.credential_key.x);
  assert_eq!(values(&y_bytes), credential.credential_key.y);
  let signed_date = alloc_bytes(cs.namespace(|| "signed"), &credential.validity.signed).unwrap();
  let valid_from = alloc_bytes(
    cs.namespace(|| "validFrom"),
    &credential.validity.valid_from,
  )
  .unwrap();
  let valid_until = alloc_bytes(
    cs.namespace(|| "validUntil"),
    &credential.validity.valid_until,
  )
  .unwrap();
  let signed = signature_structure(&mso(
    &item_digest,
    &x_bytes,
    &y_bytes,
    &digest_id,
    &signed_date,
    &valid_from,
    &valid_until,
  ));
  assert_eq!(values(&signed), credential.signature_structure());
  let digest = hash_bytes(
    cs.namespace(|| "signature hash"),
    &signed,
    issuer_signature_hash_circuit,
  )
  .unwrap();
  assert_eq!(
    values(&digest),
    IssuerSignatureHash::digest(credential.signature_structure()).to_vec()
  );
  assert!(cs.is_satisfied(), "{:?}", cs.which_is_unsatisfied());
}
