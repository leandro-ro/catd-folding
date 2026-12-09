//! In-circuit gadgets the step relation is built from.

/// ECDSA P-256 signature verification, native over the Tom-256/Jerry-256 cycle.
pub mod ecdsa;
/// ECDSA P-256 signature verification with emulated base-field arithmetic, the baseline the
/// native gadget is measured against.
pub mod ecdsa_nonnative;
/// Allocation, selection, comparison, and range helpers.
pub mod encoding;
/// 4-ary Merkle path and typed-leaf gadgets.
pub mod merkle;
/// Domain-separated native and in-circuit Poseidon hashing.
pub mod poseidon;
pub(crate) mod sha384;
