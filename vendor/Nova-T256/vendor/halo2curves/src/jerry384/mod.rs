//! Jerry-384, the prime-order cycle partner of Tom-384.
use crate::t384::impl_cycle_curve;
pub use crate::t384::{Fp as Fq, Fq as Fp};

const GX: Fp = Fp::from_raw([1, 0, 0, 0, 0, 0]);
const GY: Fp = Fp::from_raw([
    0xdbd4743ab49f9eea,
    0x6fa85c664035e8b7,
    0x4b8c310b0215e24d,
    0x13d681322656c1c2,
    0x35abcbf8fb6be657,
    0x5362d9d3d174eb45,
]);
const A: Fp = Fp::from_raw([
    0x00000000fffffffc,
    0xffffffff00000000,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
]);
const B: Fp = Fp::from_raw([
    0xdf04ec985cfff506,
    0x9ea41f7d64948fe9,
    0x990a13beb4089255,
    0xf422e5d3a567b233,
    0xe9e75eda4af7a13d,
    0x209983aa08af2dc3,
]);

// Jerry's a = -3 lets the complete group formulas use additions instead of
// Montgomery products.
fn mul_by_a(value: Fp) -> Fp {
    -(value.double() + value)
}

impl_cycle_curve!(Jerry384, Jerry384Affine, "jerry384", b"JERRY384_XMD:SHA-384_SSWU_RO_", -Fp::from(20); mul_by_a = mul_by_a);
