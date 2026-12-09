//! Run with:
//!
//! ```sh
//! cargo bench --bench auth_dict_mdoc
//! ```
//!
//! Run with a custom tree depth (`2^depth - 1` dictionary capacity):
//!
//! ```sh
//! CATD_DEPTH=16 cargo bench --bench auth_dict_mdoc
//! ```
mod shared;

use criterion::{criterion_group, criterion_main, Criterion};
use shared::profile::suite::{
  credential::{mdoc::MinimalMdocCredential, CredentialClaims},
  types::Did,
};
use shared::profile::{nist::ecdsa::SigningKey, Fp};

fn issue(issuer: &SigningKey, claims: CredentialClaims) -> MinimalMdocCredential {
  MinimalMdocCredential::issue(issuer, claims.did, claims.credential_key, [0x42; 16])
    .expect("mdoc credential")
}

fn bench_auth_dict_mdoc(c: &mut Criterion) {
  let issuer = SigningKey::from_slice(&[1; Fp::SIZE]).expect("fixture issuer key");
  let holder = SigningKey::from_slice(&[2; Fp::SIZE]).expect("fixture holder key");
  let mdoc = issue(
    &issuer,
    CredentialClaims {
      did: Did([0x42; 32]),
      credential_key: holder.verifying_key().into(),
    },
  );
  let item_bytes = mdoc.issuer_signed_item_bytes().len();
  let signature_structure = mdoc.signature_structure().len();
  let bits = Fp::SIZE * 8;
  let (block, overhead) = if bits == 384 { (128, 17) } else { (64, 9) };
  let item_blocks = (item_bytes + 9).div_ceil(64);
  let signature_blocks = (signature_structure + overhead).div_ceil(block);
  println!("minimal mdoc: one 32-byte identifier, 16-byte salt, SHA-256 item digest, P-{bits} device key and ES{bits} issuerAuth");
  println!(
    "minimal mdoc: issuerSignedItemBytes={item_bytes}, MSO={}, Sig_structure={signature_structure}, issuerAuth={} bytes; compression blocks: item={item_blocks} (SHA-256), signature={signature_blocks} (SHA-{bits}), total={}",
    mdoc.mso_bytes().len(), mdoc.issuer_auth().len(), item_blocks + signature_blocks
  );
  shared::run::<MinimalMdocCredential>(c, "mdoc", "CATD (minimal mdoc credential)", issue);
}

criterion_group! {
  name = auth_dict_mdoc;
  config = Criterion::default();
  targets = bench_auth_dict_mdoc
}
criterion_main!(auth_dict_mdoc);
