# Vendored halo2curves

This directory is a vendored copy of the `halo2curves` crate, wired into the workspace via
the `[patch.crates-io]` section in the top-level `Cargo.toml`.

- **Source**: crates.io package `halo2curves` v0.9.0 (the exact source this repository
  compiled against before vendoring), MIT OR Apache-2.0 (see `LICENSE-*`).
- **Why**: to add Jerry-256 and the Tom-384/Jerry-384 cycle. A curve cannot be defined outside `halo2curves`: the `#[macro_export]`ed
  `new_curve_impl!` macro expands to references to `pub(crate)` items
  (`serde::Compressed`, `serde::CompressedFlagConfig`) in every released version
  (checked up to v0.10.0), and the RFC 9380 hash-to-curve `Suite` is unconstructible
  outside the crate (`Suite::new` and the `Iso` fields are `pub(crate)`).
- **Modifications**:
  - `src/jerry256/mod.rs`, `src/jerry256/curve.rs` — the Jerry-256 curve. Both of its
    fields already exist in the crate (base = `secp256r1::Fp`, scalar = `t256::Fp`);
    only the curve itself is new. The source includes its parameters and independently
    generated hash-to-curve test vectors.
  - `src/t384/` and `src/jerry384/` implement the cofactor-one 384-bit groups. The curve
    parameter files are `curves/tom384` and `curves/tom384-partner-2`. The two six-limb
    fields exchange scalar and base roles. Jerry's base is the NIST P-384 coordinate field.
  - Both new groups use direct SSWU with SHA-384 XMD and 72 bytes per hash-to-field element.
    The domain prefix precedes `T384_XMD:SHA-384_SSWU_RO_` or `JERRY384_XMD:SHA-384_SSWU_RO_`.
    Tom uses Z = 8 and Jerry uses Z = −20. From this directory,
    `sage -python script/tom_jerry_384_vectors.py /path/to/curve-parameters` reproduces
    `src/t384/vectors.json`, including independent map, hash-to-group and CPU MSM vectors.
  - `derive/` vendors the source of crates.io `halo2derive` 0.2.0, used through the local
    path in `Cargo.toml`. Its field macro accepts an omitted cube root of unity and
    generates the fixed-exponent square-root formula for primes congruent to 5 modulo 8.
  - `src/curve.rs` and `src/derive/curve.rs` allow fields without a cube root of unity.
    The 384-bit groups reuse the complete group formulas. Jerry specializes multiplication
    by its curve coefficient −3 in addition and doubling. Tom uses its published general coefficient.
  - `src/serde.rs` allows finite x = 0 for the separate-flag compressed format. Jerry-384
    has two such points. The existing identity encoding and flag validation still apply.
  - `src/lib.rs` exports the additional curve modules.
  - `src/msm.rs` — **bugfix**: the batch-affine `batch_add` doubling computed the slope
    as `3x^2 / 2y`, dropping the `a`-term of the tangent (`(3x^2 + a) / 2y`). Correct for
    every `a = 0` curve upstream ships MSMs over, wrong for `a != 0` (t256, jerry256, and
    upstream's own secp256r1): once `msm_best` takes the scheduler path (n >= ~8104), a
    bucket doubling produces an off-curve point and panics in `Affine::eval` via
    `from_xy(...).unwrap()`. One-line fix (`+ C::a()`, zero for `a = 0` curves); regression
    test in Nova's `src/provider/msm.rs` (`test_msm_forced_doubling`, n = 8192 tier).
    Upstreamable as a standalone fix independent of Jerry-256.
  - `src/msm.rs` — Tom-256 CPU MSMs use the window-based algorithm from 4,000 bases.
    Tom-384 and Jerry-384 use this cutoff for the large coefficients isolated by Nova.
    The batch-affine path drops identity terms before scheduling so that its inversions
    only operate on finite bases. The 384-bit vectors exercise this case on both curves.
  - `src/t384/fields.rs` selects fixed-limb Montgomery reduction for the two cycle fields on
    AArch64 through `halo2derive::impl_tom_jerry_384_field`. Both fields have integer-oracle tests.
  - This file.
