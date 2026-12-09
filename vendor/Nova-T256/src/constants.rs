//! This module defines constants used throughout the library.

/// Number of bits used for challenge generation in the protocol.
pub const NUM_CHALLENGE_BITS: usize = 128;

/// Number of bits used for hash output sizing.
pub const NUM_HASH_BITS: usize = 250;

/// Width of each limb in bignat representation.
pub const BN_LIMB_WIDTH: usize = 64;

/// Number of limbs in the original 256-bit representation.
pub const BN_N_LIMBS: usize = 4;

/// Number of 64-bit limbs needed to represent any element of the source field.
pub const fn bn_n_limbs<F: ff::PrimeField>() -> usize {
  (F::NUM_BITS as usize).div_ceil(BN_LIMB_WIDTH)
}

/// Row count below which we use sequential iteration instead of rayon.
pub const PARALLEL_THRESHOLD: usize = 4096;
