#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec::Vec};

use core::{
    cmp,
    fmt::Debug,
    iter::Sum,
    ops::{Add, Mul, Neg, Sub},
};

use rand_core::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use crate::{
    ff::{Field, PrimeField, WithSmallOrderMulGroup},
    group::{prime::PrimeCurveAffine, Curve, Group as _, GroupEncoding},
    jerry256::{Fp, Fq},
    Coordinates, CurveAffine, CurveExt,
};

impl group::cofactor::CofactorGroup for Jerry256 {
    type Subgroup = Jerry256;

    fn clear_cofactor(&self) -> Self {
        *self
    }

    fn into_subgroup(self) -> CtOption<Self::Subgroup> {
        CtOption::new(self, 1.into())
    }

    fn is_torsion_free(&self) -> Choice {
        1.into()
    }
}

// Jerry-256 is the prime-order, `a = -3` cycle partner of Tom-256.
// The generator uses the smallest valid x-coordinate and the smaller square root.
const JERRY256_GENERATOR_X: Fp = Fp::from_raw([
    0x0000000000000003,
    0x0000000000000000,
    0x0000000000000000,
    0x0000000000000000,
]);

const JERRY256_GENERATOR_Y: Fp = Fp::from_raw([
    0xC838C72EE0BBC78A,
    0x5C94348CCA22DF1C,
    0xCACCA91A44E6496F,
    0x698E3FD821A7C568,
]);

// a  =  q − 3
const JERRY256_A: Fp = Fp::from_raw([
    0xFFFFFFFFFFFFFFFC,
    0x00000000FFFFFFFF,
    0x0000000000000000,
    0xFFFFFFFF00000001,
]);

// b  =  0x2CDD09A8723361A77749F36302FE09A79EC56761E2E3EDD12D14768F57A8E397
const JERRY256_B: Fp = Fp::from_raw([
    0x2D14768F57A8E397,
    0x9EC56761E2E3EDD1,
    0x7749F36302FE09A7,
    0x2CDD09A8723361A7,
]);

use crate::{
    impl_binops_additive, impl_binops_additive_specify_output, impl_binops_multiplicative,
    impl_binops_multiplicative_mixed, new_curve_impl,
};

new_curve_impl!(
    (pub),
    Jerry256,
    Jerry256Affine,
    Fp,
    Fq,
    (JERRY256_GENERATOR_X,JERRY256_GENERATOR_Y),
    JERRY256_A,
    JERRY256_B,
    "jerry256",
    |domain_prefix| hash_to_curve(domain_prefix, hash_to_curve_suite(b"JERRY256_XMD:SHA-256_SSWU_RO_")),
    crate::serde::CompressedFlagConfig::Extra,
    standard_sign
);

fn hash_to_curve_suite(domain: &[u8]) -> crate::hash_to_curve::Suite<Jerry256, sha2::Sha256, 48> {
    // Z : <https://datatracker.ietf.org/doc/html/rfc9380#sswu-z-code>
    // Z = -10 (Jerry-256 shares base field and a with P-256, which also uses Z = -10)
    const SSWU_Z: Fp = Fp::from_raw([
        0xFFFFFFFFFFFFFFF5,
        0x00000000FFFFFFFF,
        0x0000000000000000,
        0xFFFFFFFF00000001,
    ]);

    let iso_map = crate::hash_to_curve::Iso {
        a: Jerry256::a(),
        b: Jerry256::b(),
        map: Box::new(move |x, y, z| Jerry256 { x, y, z }),
    };

    crate::hash_to_curve::Suite::new(domain, SSWU_Z, crate::hash_to_curve::Method::SSWU(iso_map))
}

#[allow(clippy::type_complexity)]
pub(crate) fn hash_to_curve<'a>(
    domain_prefix: &'a str,
    suite: crate::hash_to_curve::Suite<Jerry256, sha2::Sha256, 48>,
) -> Box<dyn Fn(&[u8]) -> Jerry256 + 'a> {
    Box::new(move |message| suite.hash_to_curve(domain_prefix, message))
}

#[cfg(test)]
mod test {
    #[cfg(not(feature = "std"))]
    use alloc::format;

    use group::UncompressedEncoding;
    use rand_core::OsRng;

    use super::*;
    use crate::serde::SerdeObject;
    crate::curve_testing_suite!(Jerry256);
    crate::curve_testing_suite!(Jerry256, "hash_to_curve");
    crate::curve_testing_suite!(Jerry256, "ecdsa_example");
    crate::curve_testing_suite!(
        Jerry256,
        "constants",
        Fp::MODULUS,
        JERRY256_A,
        JERRY256_B,
        JERRY256_GENERATOR_X,
        JERRY256_GENERATOR_Y,
        Fq::MODULUS
    );

    // Vectors generated with an independent RFC 9380 implementation.
    #[test]
    fn test_hash_to_curve_vectors() {
        let bytes_00_to_1f: Vec<u8> = (0u8..32).collect();
        #[rustfmt::skip]
        let cases: [(&[u8], &str, &str); 4] = [
            (
                b"",
                "0xdf3f69384fe2a83272727c220ef91fd0c4ee9200888dbb721a34db9fb48a0435",
                "0x6f714dee1a26269f87c009709006a4d2b0bc57da8642f7a482715a7e5f06e31a",
            ),
            (
                b"abc",
                "0x67b466534399adfd5a32356c83e36eadf1a9ecd7d435a3a76af781ed8128390d",
                "0xbe39d633f52ea3f44c04a18b574c2b86cb9996b194dddde446cc517a4ea3dff8",
            ),
            (
                b"jerry256-test-vector",
                "0x24fc465ecf0d44d5f40610a39477c2f2f2a1da837514e208d11bd3ec32c85768",
                "0x1a97b879febd0bb1f5bbc93e1d669740e29824566aad03a463076db2e76706de",
            ),
            (
                &bytes_00_to_1f,
                "0xa4f948ba21a717f438d320bbb997f06074b3f73ce484f8583ac2a1bc6bac3dbc",
                "0x591fccd7ea0e4a259d6b37336e576fdc8ba2202308619691937ff75b3ea78781",
            ),
        ];

        let hasher = Jerry256::hash_to_curve("");
        for (message, x, y) in cases {
            let p = hasher(message).to_affine();
            assert_eq!(format!("{:?}", p.x), x);
            assert_eq!(format!("{:?}", p.y), y);
        }
    }
}
