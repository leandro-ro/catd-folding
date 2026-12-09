// The cycle exchanges these two prime fields between its base and scalar roles.
macro_rules! cycle_field {
    ($module:ident, $modulus:literal, $generator:literal) => {
        pub(super) mod $module {
            #[cfg(not(feature = "std"))]
            extern crate alloc;
            #[cfg(not(feature = "std"))]
            use alloc::vec::Vec;

            use core::convert::TryInto;

            use halo2derive::impl_tom_jerry_384_field;
            use rand_core::RngCore;
            use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

            impl_tom_jerry_384_field!(
                $module,
                Fp,
                modulus = $modulus,
                mul_gen = $generator,
                from_uniform = [64, 72, 96],
                endian = "big",
            );

            crate::extend_field_legendre!(Fp);
            crate::impl_binops_calls!(Fp);
            crate::impl_binops_additive!(Fp, Fp);
            crate::impl_binops_multiplicative!(Fp, Fp);
            crate::field_bits!(Fp);
            crate::serialize_deserialize_primefield!(Fp);
            crate::impl_from_u64!(Fp);
            crate::impl_from_bool!(Fp);

            #[cfg(test)]
            mod test {
                use super::Fp;
                use crate::{
                    arith_test, from_uniform_bytes_test, legendre_test, serde_test, test,
                };

                #[test]
                fn constants() {
                    crate::tests::field::constants::primefield_constants_test::<Fp>();
                }

                #[test]
                fn montgomery_reduction_matches_integers() {
                    #[cfg(not(feature = "std"))]
                    use super::alloc::vec;
                    use ff::PrimeField;
                    use num_bigint::BigUint;
                    use rand_chacha::ChaCha20Rng;
                    use rand_core::{RngCore, SeedableRng};

                    let p = BigUint::parse_bytes(Fp::MODULUS.trim_start_matches("0x").as_bytes(), 16).unwrap();
                    let radix = BigUint::from(1u8) << 384usize;
                    let inv_radix = radix.modpow(&(&p - 2u8), &p);
                    let raw = |x: &BigUint| {
                        let mut limbs = [0; 6];
                        for (word, limb) in limbs.iter_mut().zip(x.iter_u64_digits()) {
                            *word = limb;
                        }
                        Fp(limbs)
                    };
                    let mut cases = vec![0u8.into(), 1u8.into(), &p - 1u8, &p - 2u8, &radix >> 1usize];
                    for i in 1..6 {
                        let boundary = BigUint::from(1u8) << (64usize * i);
                        cases.extend([&boundary - 1u8, boundary]);
                    }
                    let mut rng = ChaCha20Rng::from_seed([42; 32]);
                    for _ in 0..32 {
                        let mut bytes = [0; 48];
                        rng.fill_bytes(&mut bytes);
                        cases.push(BigUint::from_bytes_le(&bytes) % &p);
                    }
                    for a in &cases {
                        let x = raw(a);
                        let repr = x.to_repr();
                        assert_eq!(BigUint::from_bytes_le(repr.as_ref()), a * &inv_radix % &p);
                        assert_eq!(Fp::from_repr(repr).unwrap(), x);
                        assert_eq!(x.square(), raw(&(a * a * &inv_radix % &p)));
                        for b in &cases {
                            let y = raw(b);
                            assert_eq!(x * y, x.mul_const(&y));
                            assert_eq!(x * y, raw(&(a * b * &inv_radix % &p)));
                        }
                    }
                }

                arith_test!(Fp);
                legendre_test!(Fp);
                test!(arith, Fp, sqrt_test, 1000);

                serde_test!(Fp PrimeFieldBits);
                from_uniform_bytes_test!(Fp, 1000, L 96, L 72, L 64);
            }
        }
    };
}

cycle_field!(
    tom,
    "fffffffffffffffffffffffffffffffffffffffffffffffeaf5f689f8669fb41b08d5f5edffd26599c434bbd978917c5",
    "2"
);

cycle_field!(
    jerry,
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    "13"
);
