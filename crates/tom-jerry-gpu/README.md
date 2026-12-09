# CUDA MSM for Nova

An optional CUDA backend that accelerates large multi-scalar multiplications
(MSMs) on Tom/Jerry-256, Tom/Jerry-384, and Pallas/Vesta during Nova folding.

## Build and check

CUDA builds require Rust 1.88 or later, x86-64 Linux, CUDA 12 or later with a
compatible C++17 compiler, and an NVIDIA GPU (Volta or newer) that supports
cooperative launch. The build targets the visible GPUs by default. Set
`CATD_CUDA_ARCH` to target a specific architecture.

From the repository root, build with CUDA and run the CPU/GPU proof checks:

```sh
cargo build --locked --release --features gpu
cargo test --locked --release --features gpu --test integration gpu_execution -- --ignored --test-threads=1
cargo test --manifest-path vendor/Nova-T256/Cargo.toml --release --features gpu --lib gpu_msm_matches_cpu_and_independent_oracles -- --ignored
```

The host checks use Python 3 and a C++17 compiler with ASan and UBSan:

```sh
python3 crates/tom-jerry-gpu/tests/host_oracle.py
python3 crates/tom-jerry-gpu/tests/scratch_lifetime.py
```

See the [benchmark results](../../benches/README.md#ecdsa-folds).

## Implementation

The backend instantiates [Sppark](https://github.com/supranational/sppark)'s
Pippenger template for all six curves. Each base has one shifted affine point per 32-bit
scalar chunk. The resident table costs 512 bytes per base for Tom/Jerry-256
and Pallas/Vesta (8 × 64 bytes), and 1,152 bytes for Tom/Jerry-384 (12 × 96
bytes). Buckets and temporary storage are additional. The [Rust/CUDA interface](src/lib.rs)
uses canonical little-endian coordinates and scalars. The backend is variable-time
and uploads private prover scalars.

The vendored Sppark revision is `08033103c14ff3c742e710b9463dde42acc0f058`
under the [Apache-2.0 license](vendor/sppark/LICENSE).
