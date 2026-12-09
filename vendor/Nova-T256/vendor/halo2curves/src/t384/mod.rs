//! Tom-384, the prime-order cycle partner of Jerry-384.
mod fields;
pub use fields::{jerry::Fp as Fq, tom::Fp};

mod curve;
pub(crate) use curve::impl_cycle_curve;

const GX: Fp = Fp::from_raw([2, 0, 0, 0, 0, 0]);
const GY: Fp = Fp::from_raw([
    0xe020bc04d2e59e8b,
    0x0e2b41028046866e,
    0xbd00aa758298f5cd,
    0x5e38f5e0ca1c44b6,
    0x07a0934e1d383fef,
    0x06877d000515d0d3,
]);
const A: Fp = Fp::from_raw([
    0xd26c9076826940ba,
    0x8dc0a2d97fbf031e,
    0x2813a944cea15df7,
    0x62cce56abd72dfc4,
    0xac481f8b2870c489,
    0x821dfdc940e7f074,
]);
const B: Fp = Fp::from_raw([
    0x62a2cce400cb1e4b,
    0x9e9f684099f2a51c,
    0x74ea0dee48a4ec0c,
    0x0499223db5e004c6,
    0x87d37f8c4fee893c,
    0x9b5b584b655fdcb0,
]);

impl_cycle_curve!(
    T384,
    T384Affine,
    "t384",
    b"T384_XMD:SHA-384_SSWU_RO_",
    Fp::from(8)
);

#[cfg(test)]
mod vectors;
