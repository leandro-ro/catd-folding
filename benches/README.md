# Benchmarks

## Running the benchmarks

Run from the repository root. Cargo uses the CPU by default. Add `--features gpu`
to enable CUDA. Set `CUDA_VISIBLE_DEVICES` to select the device and `RAYON_NUM_THREADS`
to set the worker count. Benchmarks default to Tom/Jerry-384 and P-384. The mdoc
benchmark hashes the identifier item with SHA-256 and checks an ES384 issuer signature.
Use `--no-default-features` for Tom/Jerry-256 and P-256. [CUDA backend](../crates/tom-jerry-gpu/README.md)

CUDA accelerates large commitment multiscalar multiplications (MSMs). Circuit
synthesis, R1CS arithmetic, setup, and verification run on the CPU.

## CATD operations

`auth_dict_custom` and `auth_dict_mdoc` benchmark the same operations with the custom
Poseidon/ECDSA and mdoc credentials. Each starts with 256 entries. Write timings
cover a fresh-entry write, from authorization checks through the Nova fold.
Checkpoint publication measures compression. The client benchmark `verify_head` times
CPU verification of an in-memory compressed checkpoint. Deployment measures setup on the CPU.

```sh
cargo bench --locked --bench auth_dict_custom
cargo bench --locked --bench auth_dict_mdoc
cargo bench --locked --no-default-features --bench auth_dict_mdoc
```

Set `CATD_DEPTH` to choose an even depth from 16 to 62 (default 32). A Criterion
filter after `--` selects an operation. The overnight script runs both profiles at
depths 16, 24, and 32 and then runs the ECDSA suite, including the counter-only
baseline. It uses 100 samples for each reported operation. It defaults to
`--cycle 384`. Use `--cycle 256` or `--cycle both` to include the 256-bit suite.
A combined run executes the full 256 schedule followed by the full 384 schedule.
Logs go under `benches/{256,384}/{cpu,gpu}/`. The two suites use distinct Criterion IDs.

```sh
./benches/run_overnight.sh
./benches/run_overnight.sh --cycle 256
./benches/run_overnight.sh --gpu --cycle both
```

The CATD and ECDSA tables report Criterion point estimates from 100 samples per
operation on these test configurations:

- **CPU config** used a 12-core Apple M4 Pro laptop with 48 GB of memory.
- **GPU config** used one NVIDIA L40S on an AMD EPYC 9554 Linux server.

### P-384 CATD results

#### CPU config

| Credential | Depth | Write constraints | Write | Publish checkpoint | Verify head | Verify lookup | Deployment | Log |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Custom | 16 | 40,537 | 136.03 ms | 8.0516 s | 110.75 ms | 287.84 µs | 2.0220 s | [Raw](384/cpu/auth_dict_custom-depth-16-20261206T153939Z.txt) |
| Custom | 24 | 45,225 | 145.70 ms | 8.0531 s | 112.25 ms | 402.61 µs | 2.1293 s | [Raw](384/cpu/auth_dict_custom-depth-24-20261206T153939Z.txt) |
| Custom | 32 | 49,913 | 154.97 ms | 8.0441 s | 112.40 ms | 515.76 µs | 2.2349 s | [Raw](384/cpu/auth_dict_custom-depth-32-20261206T153939Z.txt) |
| mdoc | 16 | 345,372 | 316.50 ms | 52.405 s | 553.94 ms | 287.79 µs | 8.1289 s | [Raw](384/cpu/auth_dict_mdoc-depth-16-20261206T153939Z.txt) |
| mdoc | 24 | 350,060 | 325.49 ms | 51.881 s | 554.45 ms | 401.97 µs | 8.2377 s | [Raw](384/cpu/auth_dict_mdoc-depth-24-20261206T153939Z.txt) |
| mdoc | 32 | 354,748 | 335.17 ms | 52.065 s | 554.97 ms | 516.02 µs | 8.3318 s | [Raw](384/cpu/auth_dict_mdoc-depth-32-20261206T153939Z.txt) |

At depth 32 on the CPU config, `cargo bench --locked --bench reader_baseline` measures 0.507 ms to verify a P-384 opening against an authenticated root and 1.656 ms to verify the same opening, the mdoc credential, and the holder signature ([raw log](384/cpu/reader_baseline-depth-32-20261207T085856Z.txt)).

#### GPU config

| Credential | Depth | Write constraints | Write | Publish checkpoint | Deployment (CPU) | Log |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Custom | 16 | 40,537 | 57.268 ms | 779.19 ms | 3.0316 s | [Raw](384/gpu/auth_dict_custom-depth-16-20261206T130206Z.txt) |
| Custom | 24 | 45,225 | 61.125 ms | 777.97 ms | 3.2329 s | [Raw](384/gpu/auth_dict_custom-depth-24-20261206T130206Z.txt) |
| Custom | 32 | 49,913 | 64.502 ms | 785.36 ms | 3.3615 s | [Raw](384/gpu/auth_dict_custom-depth-32-20261206T130206Z.txt) |
| mdoc | 16 | 345,372 | 96.322 ms | 2.8590 s | 9.8603 s | [Raw](384/gpu/auth_dict_mdoc-depth-16-20261206T130206Z.txt) |
| mdoc | 24 | 350,060 | 102.22 ms | 2.9766 s | 10.064 s | [Raw](384/gpu/auth_dict_mdoc-depth-24-20261206T130206Z.txt) |
| mdoc | 32 | 354,748 | 103.12 ms | 2.9875 s | 10.250 s | [Raw](384/gpu/auth_dict_mdoc-depth-32-20261206T130206Z.txt) |

### P-256 CATD results

#### CPU config

| Credential | Depth | Write constraints | Write | Publish checkpoint | Verify head | Verify lookup | Deployment | Log |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Custom | 16 | 34,583 | 62.368 ms | 2.9718 s | 46.850 ms | 132.25 µs | 1.1405 s | [Raw](256/cpu/auth_dict_custom-depth-16-20261207T210901Z.txt) |
| Custom | 24 | 40,167 | 67.808 ms | 2.9716 s | 46.523 ms | 184.68 µs | 1.2128 s | [Raw](256/cpu/auth_dict_custom-depth-24-20261207T210901Z.txt) |
| Custom | 32 | 45,751 | 72.868 ms | 3.0022 s | 46.885 ms | 237.86 µs | 1.2854 s | [Raw](256/cpu/auth_dict_custom-depth-32-20261207T210901Z.txt) |
| mdoc | 16 | 229,275 | 129.89 ms | 10.149 s | 121.09 ms | 131.95 µs | 2.7820 s | [Raw](256/cpu/auth_dict_mdoc-depth-16-20261207T210901Z.txt) |
| mdoc | 24 | 234,859 | 134.70 ms | 10.235 s | 121.43 ms | 184.43 µs | 2.8539 s | [Raw](256/cpu/auth_dict_mdoc-depth-24-20261207T210901Z.txt) |
| mdoc | 32 | 240,443 | 140.45 ms | 10.146 s | 124.37 ms | 236.90 µs | 2.9256 s | [Raw](256/cpu/auth_dict_mdoc-depth-32-20261207T210901Z.txt) |

#### GPU config

The table shows server-side operations.

| Credential | Depth | Write constraints | Write | Publish checkpoint | Deployment (CPU) | Log |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Custom | 16 | 34,583 | 25.806 ms | 355.17 ms | 1.7338 s | [Raw](256/gpu/auth_dict_custom-depth-16-20261207T174039Z.txt) |
| Custom | 24 | 40,167 | 27.442 ms | 356.72 ms | 1.8708 s | [Raw](256/gpu/auth_dict_custom-depth-24-20261207T174039Z.txt) |
| Custom | 32 | 45,751 | 29.599 ms | 359.13 ms | 2.0277 s | [Raw](256/gpu/auth_dict_custom-depth-32-20261207T174039Z.txt) |
| mdoc | 16 | 229,275 | 47.216 ms | 811.83 ms | 3.5006 s | [Raw](256/gpu/auth_dict_mdoc-depth-16-20261207T174039Z.txt) |
| mdoc | 24 | 234,859 | 49.354 ms | 823.13 ms | 3.7324 s | [Raw](256/gpu/auth_dict_mdoc-depth-24-20261207T174039Z.txt) |
| mdoc | 32 | 240,443 | 50.484 ms | 826.60 ms | 3.7644 s | [Raw](256/gpu/auth_dict_mdoc-depth-32-20261207T174039Z.txt) |

## ECDSA folds

Each ECDSA observation extends a warm one-step Nova proof by one step using an inverse-scalar
P-384 or P-256 ECDSA fixture `(r, s⁻¹)`. The timer covers `prove_step`. Setup, fixture generation,
proof cloning, and CPU verification are outside the timer.
Each suite runs counter-only and emulated ECDSA folds on both cycles, plus native
ECDSA on Tom/Jerry. The emulated gadget uses six 64-bit limbs for P-384 and four
for P-256.
The [emulated gadget](../src/gadgets/ecdsa_nonnative.rs) uses incomplete affine
addition. The P-256 baseline has a documented completeness exception for four scalars.

```sh
cargo bench --locked --bench ecdsa_cycles
RAYON_NUM_THREADS=24 cargo bench --locked --features gpu --bench ecdsa_cycles
```

Both commands default to 100 samples per circuit. Use `CURVE` to select a cycle by
substring and `ECDSA_CYCLES_SAMPLES` to change the sample count.

The baseline times one Nova fold of a circuit containing only the counter constraint.

### P-384 ECDSA results

[CPU log](384/cpu/ecdsa_cycles-20261206T153939Z.txt) · [GPU raw log](384/gpu/ecdsa_cycles-20261206T130206Z.txt)

| Cycle | Gadget | Constraints | CPU config | GPU config |
| --- | --- | ---: | ---: | ---: |
| Tom/Jerry-384 | Counter-only baseline | 1 | 43.368 ms | 22.517 ms |
| Tom/Jerry-384 | Native | 10,351 | 63.342 ms | 28.794 ms |
| Tom/Jerry-384 | Emulated | 6,389,648 | 1.1269 s | 1.6379 s |
| Pallas/Vesta | Emulated | 7,423,820 | 746.21 ms | 1.2366 s |

### P-256 ECDSA results

The GPU run used 24 CPU workers pinned to one NUMA node.
[CPU log](256/cpu/ecdsa_cycles-20261207T210901Z.txt) · [GPU log](256/gpu/ecdsa_cycles-20261207T174039Z.txt)

| Cycle | Gadget | Constraints | CPU config | GPU config |
| --- | --- | ---: | ---: | ---: |
| Tom/Jerry | Counter-only baseline | 1 | 22.609 ms | 12.326 ms |
| Tom/Jerry | Native | 7,153 | 28.213 ms | 14.895 ms |
| Tom/Jerry | Emulated | 3,302,896 | 337.38 ms | 544.21 ms |
| Pallas/Vesta | Emulated | 3,302,896 | 338.51 ms | 558.16 ms |

Emulating P-256 adds millions of constraints. Circuit synthesis builds the witness
on a single CPU thread, so single-core performance matters for that stage.
The CPU also performs R1CS field arithmetic, some of which runs in parallel.
CUDA offloads large commitment MSMs, with data transfers and synchronization
included in the fold time.
For the GPU configuration to come out ahead, any MSM savings must outweigh those
offload costs and any extra time the server CPU spends on the rest of the fold.
