//! Compares two readers of the same authenticated Merkle root, without running Nova.

mod shared;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use shared::profile::suite::{
  commitment::{DictKey, DictTree},
  credential::{mdoc::MinimalMdocCredential, CredentialScheme},
  encoding::public_key_to_fields,
  hash::{credential_key_commitment, dict_key, prehash, write_digest},
  lookup::{verify_lookup, LookupProof, LookupResult},
  types::{AuthDictError, CredentialSalt, Did, E2eeKey, PublicKey, SignatureBytes},
};
use shared::profile::{
  nist::ecdsa::signature::hazmat::PrehashVerifier, nist::ecdsa::SigningKey, Fp,
};
use shared::{sign, value, written_did, DEFAULT_DEPTH, PREFILL, SAMPLES};

struct SignedEntry {
  credential: MinimalMdocCredential,
  credential_salt: CredentialSalt,
  holder_signature: SignatureBytes,
}

impl SignedEntry {
  fn verify(
    &self,
    root: Fp,
    deployment: Fp,
    did: Did,
    opening: &LookupProof,
    issuer: PublicKey,
  ) -> Result<E2eeKey, AuthDictError> {
    let LookupResult::Present {
      credential_commitment,
      e2ee_key,
      version,
    } = verify_lookup(root, DEFAULT_DEPTH, did, opening)?
    else {
      return Err(AuthDictError::InvalidCommitment);
    };

    let claims = MinimalMdocCredential::verify(&self.credential, issuer)?;
    let (x, y) = public_key_to_fields(claims.credential_key)?;
    if claims.did != did
      || credential_key_commitment(x, y, self.credential_salt) != credential_commitment
    {
      return Err(AuthDictError::MalformedCredential);
    }

    let digest = prehash(write_digest(
      deployment,
      did,
      credential_commitment,
      e2ee_key,
      version,
    ));
    let signature = self
      .holder_signature
      .signature()
      .map_err(|_| AuthDictError::InvalidEncoding)?;
    claims
      .credential_key
      .verifying_key()?
      .verify_prehash(&digest, &signature)
      .map_err(|_| AuthDictError::InvalidSignature)?;
    Ok(e2ee_key)
  }
}

fn bench_reader_baseline(c: &mut Criterion) {
  let issuer = SigningKey::from_slice(&[1; Fp::SIZE]).expect("fixture issuer key");
  let issuer_key = issuer.verifying_key().into();
  let holder = SigningKey::from_slice(&[2; Fp::SIZE]).expect("fixture holder key");
  let holder_key = holder.verifying_key().into();
  let (x, y) = public_key_to_fields(holder_key).expect("holder coordinates");
  let deployment = Fp::from(3);
  let mut tree = DictTree::new(DEFAULT_DEPTH).expect("dictionary");
  for index in 0..PREFILL {
    let commitment = credential_key_commitment(x, y, (index as u128).to_be_bytes());
    tree
      .write(
        DictKey::from_field(dict_key(written_did(index))),
        commitment,
        value(index),
      )
      .expect("prefill leaf");
  }
  let root = tree.root();
  let did = written_did(0);
  let key = DictKey::from_field(dict_key(did));
  let opening = LookupProof::Present(tree.membership(key).expect("membership opening"));
  let credential_salt = [0; 16];
  let commitment = credential_key_commitment(x, y, credential_salt);
  let credential =
    MinimalMdocCredential::issue(&issuer, did, holder_key, [0x42; 16]).expect("mdoc credential");
  let entry = SignedEntry {
    credential,
    credential_salt,
    holder_signature: sign(
      &holder,
      prehash(write_digest(deployment, did, commitment, value(0), 1)),
    ),
  };

  assert_eq!(tree.entry_count(), PREFILL as u64);
  assert_eq!(
    entry.verify(root, deployment, did, &opening, issuer_key),
    Ok(value(0))
  );
  tree
    .write(key, commitment, value(PREFILL))
    .expect("replace value");
  let changed = LookupProof::Present(tree.membership(key).expect("changed opening"));
  assert_eq!(
    entry.verify(tree.root(), deployment, did, &changed, issuer_key),
    Err(AuthDictError::InvalidSignature),
  );

  let bits = Fp::SIZE * 8;
  println!("P-{bits} reader baseline: depth {DEFAULT_DEPTH}, {PREFILL} entries, SHA-256 item digest, ES{bits} issuerAuth");
  let mut group = c.benchmark_group(format!(
    "reader-baseline-{bits}/d{DEFAULT_DEPTH}-n{PREFILL}"
  ));
  group.sample_size(SAMPLES);
  group.bench_function("opening_only", |b| {
    b.iter(|| {
      verify_lookup(
        black_box(root),
        DEFAULT_DEPTH,
        black_box(did),
        black_box(&opening),
      )
      .expect("verify lookup")
    })
  });
  group.bench_function("direct_verification", |b| {
    b.iter(|| {
      black_box(&entry)
        .verify(
          black_box(root),
          black_box(deployment),
          black_box(did),
          black_box(&opening),
          black_box(issuer_key),
        )
        .expect("verify signed entry")
    })
  });
  group.finish();
}

criterion_group!(benches, bench_reader_baseline);
criterion_main!(benches);
