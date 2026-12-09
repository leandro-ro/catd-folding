// Both cycle groups have cofactor one and use direct simplified SWU on their
// published models.
macro_rules! impl_cycle_curve {
    ($curve:ident, $affine:ident, $id:literal, $dst:literal, $z:expr $(; mul_by_a = $scale:path)?) => {
        #[cfg(not(feature = "std"))]
        extern crate alloc;
        #[cfg(not(feature = "std"))]
        use alloc::boxed::Box;

        use core::{cmp, fmt::Debug, iter::Sum, ops::{Add, Mul, Neg, Sub}};
        use rand_core::RngCore;
        use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
        use crate::{
            ff::{Field, PrimeField},
            group::{prime::PrimeCurveAffine, Curve, Group as _, GroupEncoding},
            hash_to_curve::{hash_to_curve, Iso, Method, Suite},
            impl_binops_additive, impl_binops_additive_specify_output, impl_binops_multiplicative,
            impl_binops_multiplicative_mixed, new_curve_impl, Coordinates, CurveAffine, CurveExt,
        };

        new_curve_impl!(
            (pub), $curve, $affine, Fp, Fq, (GX, GY), A, B, $id,
            |prefix| hash_to_curve(prefix, Suite::<$curve, sha2::Sha384, 72>::new(
                $dst, $z, Method::SSWU(Iso { a: A, b: B, map: Box::new(|x, y, z| $curve { x, y, z }) })
            )),
            crate::serde::CompressedFlagConfig::Extra, standard_sign, no_endo $(; mul_by_a = $scale)?
        );

        impl group::cofactor::CofactorGroup for $curve {
            type Subgroup = Self;
            fn clear_cofactor(&self) -> Self { *self }
            fn into_subgroup(self) -> CtOption<Self> { CtOption::new(self, 1.into()) }
            fn is_torsion_free(&self) -> Choice { 1.into() }
        }

        #[cfg(test)]
        mod test {
            use super::*;
            #[cfg(feature = "std")]
            use crate::serde::SerdeObject;
            use group::UncompressedEncoding;
            use rand_core::OsRng;

            crate::curve_testing_suite!($curve);
            crate::curve_testing_suite!($curve, "hash_to_curve");
            crate::curve_testing_suite!($curve, "constants", Fp::MODULUS, A, B, GX, GY, Fq::MODULUS);
        }
    };
}
pub(crate) use impl_cycle_curve;
