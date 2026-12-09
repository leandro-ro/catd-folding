//! Run with:
//!
//! ```sh
//! cargo bench --bench auth_dict_custom
//! ```
//!
//! Run with a custom tree depth (`2^depth - 1` dictionary capacity):
//!
//! ```sh
//! CATD_DEPTH=16 cargo bench --bench auth_dict_custom
//! ```
mod shared;

use criterion::{criterion_group, criterion_main, Criterion};
use shared::profile::suite::credential::poseidon_ecdsa::PoseidonEcdsaCredential;

fn bench_auth_dict_custom(c: &mut Criterion) {
  shared::run::<PoseidonEcdsaCredential>(
    c,
    "custom",
    "CATD (custom Poseidon/ECDSA credential)",
    |issuer, claims| PoseidonEcdsaCredential::issue(issuer, claims.did, claims.credential_key),
  );
}

criterion_group! {
  name = auth_dict_custom;
  config = Criterion::default();
  targets = bench_auth_dict_custom
}
criterion_main!(auth_dict_custom);
