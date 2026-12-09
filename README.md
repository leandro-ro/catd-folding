# Credential-Authorized Transparency Dictionary (CATD)

This repository implements the Credential-Authorized Transparency Dictionary (CATD) construction
from our paper, instantiated for key transparency with Nova-style folding over the
Tom/Jerry-256 and Tom/Jerry-384 curve cycles. The SageMath scripts are in the
[Tom/Jerry curve cycles repository](https://github.com/leandro-ro/tom-jerry-cycles).

Holders register and update end-to-end encryption public keys under issuer-certified identifiers.
The operator folds authorized updates into one recursive proof, while clients verify a
constant-size CATD head and per-identifier lookup proofs. Checkpoint freshness and non-equivocation
remain obligations of the external publication mechanism. Two credential schemes are implemented:
a custom Poseidon/ECDSA credential and a compact ISO/IEC 18013-5 mdoc profile.

## Quick start

The CATD server demo exercises setup, authorized writes, head publication, and verified lookups
through the public API. Each run processes four epochs of 100 writes.

```sh
cargo run --release --example server_directory_demo
cargo run --release --example server_directory_demo -- --credential mdoc
```

To register an entry, sample a fresh 16-byte credential salt with a cryptographic RNG. The holder
keeps the salt for later writes and shares it only with the operator.

```rust
let parameters = Arc::new(SystemParameters::<PoseidonEcdsaCredential>::setup(config, issuer)?);
let mut operator = Operator::new(parameters.clone())?;
let (request, record) = holder::authorize::<PoseidonEcdsaCredential>(
    &holder_key,
    parameters.delta(),
    claims,
    Some(credential),
    credential_salt,
    new_key,
    1,
)?;
operator.write(request, true)?;
let previous = VerifiedHead::genesis(&parameters)?;
let checkpoint = operator.publish_checkpoint()?.verify_extension(&parameters, &previous)?;
holder::confirm_write(&checkpoint, &record, &operator.lookup_proof(claims.did)?)?;
```

The top-level imports and the [server demo](examples/server_directory_demo.rs) use Tom/Jerry-256.
For Tom/Jerry-384, import the same modules from `auth_dict_via_folding::suite384` and use
`p384::ecdsa::SigningKey` for the issuer and holder.

## CPU and CUDA execution

Our CUDA backend adapts Sppark's Pippenger MSM implementation for both Tom/Jerry cycles.
We also instantiate the same implementation for Pallas/Vesta as a CUDA reference
in the [ECDSA fold benchmarks](benches/README.md#ecdsa-folds).

CPU is the default. On x86-64 Linux with NVIDIA CUDA, build with `--features gpu`
and call `operator.set_prover_execution(ProverExecution::cuda(24, 0)?)` to accelerate
large MSMs in writes and checkpoint generation. Verification stays on the CPU.
Use `ProverExecution::normal()` to switch back. A runtime CUDA failure requires
discarding the operator. See the [CUDA build and test instructions](crates/tom-jerry-gpu/README.md).

## Credential profiles

### Custom Poseidon/ECDSA credential

The custom credential contains a 32-byte identifier, a credential public key, and an issuer ECDSA
signature on the deployment's P-256 or P-384 curve. The signed value is a domain-separated
Poseidon digest of the identifier limbs and public-key coordinates:

```text
credential = (identifier, credential_key, issuer_signature)
digest     = Poseidon(CREDENTIAL_DOMAIN, identifier_hi, identifier_lo, key_x, key_y)
signature  = ECDSA_sign_prehash(issuer_key, bytes(digest))
```

The circuit allocates the identifier and key, recomputes the Poseidon digest, verifies the issuer
signature, and returns the same identifier and key as the claims authorized to write.

### Compact mdoc credential

The mdoc follows the ISO/IEC 18013-5 issuer-signed data model. The CATD benchmark creates
credentials with the byte-exact fixed-profile issuer in `src/credential/mdoc/`. As an independent
reference, `examples/issue_mdoc.rs` issues the same profile through version 0.2 of SpruceID's
`isomdl` library. The example and tests check that the local `IssuerSignedItemBytes`, Mobile
Security Object (MSO), and COSE `Sig_structure` match the values produced by `isomdl`.

The profile contains one `IssuerSignedItem` in namespace `org.example.authdict`. Its
`elementIdentifier` is `identifier`, and its `elementValue` is the holder's 32-byte identifier.
The MSO binds the item's SHA-256 digest, the holder's device key, document type
`org.example.authdict.1`, and the validity dates. The circuit verifies `issuerAuth` over the COSE
`Sig_structure` using ES256 in the P-256 suite and ES384 in the P-384 suite.

To generate a P-384 credential and a diagnostic rendering, run:

```sh
cargo run --release --example issue_mdoc
```

This writes `cred/minimal-mdoc.cbor` and `cred/minimal-mdoc.md`.

## Layout

- `src/` — the CATD implementation: dictionary commitments, write circuit, credential schemes,
  Nova setup, and operator/holder/head paths
- `tests/` — one integration-test target with CATD and mdoc suites
- `examples/` — the CATD server demo and an mdoc issuance utility
- `benches/` — per-operation and credential-format benchmarks

## Build

The crate depends on `nova-snark` via a path dependency on the vendored `Nova-T256` fork in
`vendor/` (the Tom/Jerry cycles plus a vendored `halo2curves`).

```sh
cargo test --release                # fast tests; proof-folding tests are #[ignore]d
cargo test --release -- --ignored   # the full folding/compression tests
```

## Benchmarks

See the [benchmark documentation and results](benches/README.md).

## Vendored dependencies

See the change inventories for [Nova-T256](vendor/Nova-T256/VENDORED.md)
and [halo2curves](vendor/Nova-T256/vendor/halo2curves/VENDORED.md).
