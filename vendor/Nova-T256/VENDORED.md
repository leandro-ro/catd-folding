# Nova-T256 changes

This directory is a vendored fork of the crates.io package `nova-snark` v0.75.0. It adds the
Tom/Jerry 256-bit and 384-bit curve cycles.

## File inventory

Compared with the pristine `nova-snark` v0.75.0 package (excluding crates.io packaging metadata):

- `src/provider/t256_jerry.rs` — Nova group implementations and aliases for both Tom/Jerry cycles, plus hash-to-curve and group-operation tests.
- `src/provider/mod.rs` — registers `T256Engine`, `Jerry256Engine`, `T384Engine`, and `Jerry384Engine` with Pedersen commitments,
  Poseidon random oracles, and Keccak transcripts.
- `src/provider/msm.rs` — makes XYZZ doubling correct for curves with nonzero `a`,
  retains the large-MSM batch-affine regression test, and dispatches sufficiently
  large Tom/Jerry and Pallas/Vesta MSMs to the optional CUDA backend. For Jerry-384, the CPU
  dispatch uses the window MSM from 4,000 bases in the large signed-scalar group.
- `src/provider/execution.rs` — selects CPU or CUDA execution. CUDA handles own a bounded
  worker pool and GPU context. Workers hold weak context references so the last handle
  controls cleanup. A shared CPU pool isolates nested CPU scopes.
- `src/provider/gpu.rs` — adapts the optional `crates/tom-jerry-gpu` backend with canonical
  encodings, bounded resident base caches, output validation, and CPU/GPU equivalence tests.
- `src/provider/pedersen.rs` — adds CUDA/CPU equality tests for commitments with nonzero
  blinding, canonical serialization and transcript encodings; the commitment formula is unchanged.
- `src/gadgets/ecc.rs` — makes native and circuit elliptic-curve operations work for nonzero `a`
  and adds Tom-256/Jerry-256 coverage.
- `src/frontend/gadgets/poseidon/{mod.rs,circuit2.rs,circuit2_witness.rs,poseidon_inner.rs,preprocessing.rs,round_numbers.rs,serde_impl.rs}` — selects a field-valid Poseidon S-box (`x^5` or `x^7`), derives the corresponding round counts and constants, updates circuit/witness synthesis, and validates serialized parameters. This is required because `x^5` is not a permutation of the P-256 base field.
- `src/frontend/gadgets/poseidon/round_constants.rs` generates Grain candidates at the
  field's representation width. The 384-bit fields use the general round-number calculation
  with the actual modulus bit length and the existing 128-bit target.
- `src/constants.rs`, `src/gadgets/{utils.rs,ecc.rs,nonnative/{util.rs,bignat.rs}}`,
  `src/r1cs/mod.rs` and `src/nova/circuit/r1cs.rs` use six 64-bit limbs for 384-bit
  foreign elements on both sides of the transcript. A 128-bit folding challenge times
  a range-checked 250-bit public input fits in the 384-bit native field. The circuit
  multiplies them natively and reduces the accumulated result modulo the scalar order.
- `src/provider/traits.rs` reads field-width representations in the EVM-compatible decoder.
- `src/nova/mod.rs` tests a two-step 384-bit counter proof, compression, serialization
  and rejection of an altered output.
- `src/frontend/gadgets/{multieq.rs,uint32.rs}` — avoids building or repeatedly cloning discarded
  linear combinations during witness generation.
- `src/frontend/mod.rs`, `src/neutron/circuit/mod.rs`, `src/neutron/mod.rs`,
  `src/neutron/nifs.rs`, `src/nova/circuit/mod.rs`, `src/nova/mod.rs`, `src/nova/nifs.rs`,
  `src/provider/curve_property_tests.rs`, `src/provider/keccak.rs`,
  `src/provider/poseidon.rs`, `src/r1cs/mod.rs`, and `src/spartan/direct.rs` — extend the existing
  upstream tests to the Tom-256/Jerry-256 cycle.
- `src/nova/mod.rs` also tests Normal verification rejecting validly encoded, altered primary
  and secondary commitments in a CUDA-produced proof; production proving and verification are unchanged.
- `Cargo.toml` — patches `halo2curves` to the vendored copy and declares the optional GPU dependency.
- `vendor/halo2curves/` — vendored `halo2curves` v0.9.0 with Jerry-256, CPU support for the Tom-384/Jerry-384 cycle, and a nonzero-`a` MSM
  bugfix; see `vendor/halo2curves/VENDORED.md` for its exact inventory.
- `.gitignore` — repository housekeeping only.
- This file.
