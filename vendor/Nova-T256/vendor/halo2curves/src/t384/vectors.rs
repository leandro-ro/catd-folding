// Independent Sage vectors from script/tom_jerry_384_vectors.py.
use ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use serde_json::Value;

use super::T384;
use crate::{
    hash_to_curve::sswu_map_to_curve, jerry384::Jerry384, msm::msm_best, CurveAffine, CurveExt,
};

fn from_hex<F: PrimeField>(s: &str) -> F {
    let mut repr = F::Repr::default();
    hex::decode_to_slice(s, repr.as_mut()).unwrap();
    repr.as_mut().reverse();
    F::from_repr(repr).unwrap()
}

fn check_xy<C: CurveAffine>(point: C, x: &Value, y: &Value) {
    let (x, y) = (x.as_str().unwrap(), y.as_str().unwrap());
    let coords = point.coordinates().unwrap();
    assert_eq!(*coords.x(), from_hex(x));
    assert_eq!(*coords.y(), from_hex(y));

    let mut encoded = C::Repr::default();
    encoded.as_mut()[0] = (hex::decode(y).unwrap()[47] & 1) << 7;
    hex::decode_to_slice(x, &mut encoded.as_mut()[1..]).unwrap();
    assert_eq!(point.to_bytes().as_ref(), encoded.as_ref());
    assert_eq!(C::from_bytes(&encoded).unwrap(), point);
}

fn check<C: CurveExt>(z: C::Base, from_xyz: fn(C::Base, C::Base, C::Base) -> C) {
    let vectors: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let v = &vectors[C::CURVE_ID];
    let generator = C::Base::from(v["generator"].as_u64().unwrap());
    assert_eq!(C::Base::MULTIPLICATIVE_GENERATOR, generator);
    assert!(bool::from(generator.sqrt().is_none()));
    assert_eq!(C::Base::ZERO.sqrt().unwrap(), C::Base::ZERO);

    for row in v["maps"].as_array().unwrap() {
        let u = from_hex(row[0].as_str().unwrap());
        let (x, y, z) = sswu_map_to_curve::<C>(u, z, C::a(), C::b());
        check_xy(from_xyz(x, y, z).to_affine(), &row[1], &row[2]);
    }
    for row in v["hashes"].as_array().unwrap() {
        let hash = C::hash_to_curve(row[0].as_str().unwrap());
        let message = hex::decode(row[1].as_str().unwrap()).unwrap();
        check_xy(hash(&message).to_affine(), &row[2], &row[3]);
    }

    // Exercise both the small MSM and batch-affine window dispatch with the same
    // oracle.
    let g = C::generator();
    let bases = [
        g.to_affine(),
        g.double().to_affine(),
        (g.double() + g).to_affine(),
        C::identity().to_affine(),
    ];
    let two = C::ScalarExt::from(2);
    let scalars = [
        two.pow_vartime([383]) + C::ScalarExt::from(7),
        -two,
        two.pow_vartime([319]) + C::ScalarExt::ONE,
        C::ScalarExt::from(4),
    ];
    let small = msm_best(&scalars, &bases);
    check_xy(small.to_affine(), &v["msm"][0], &v["msm"][1]);
    let repeats = 2731;
    assert_eq!(
        msm_best(&scalars.repeat(repeats), &bases.repeat(repeats)),
        small * C::ScalarExt::from(repeats as u64)
    );

    // The full-width field uses a separate flag byte followed by canonical
    // big-endian x.
    let mut repr = g.to_bytes();
    assert_eq!(repr.as_ref().len(), 49);
    repr.as_mut()[0] |= 1;
    assert!(bool::from(C::from_bytes(&repr).is_none()));
    let mut repr = C::identity().to_bytes();
    let mut infinity = [0; 49];
    infinity[0] = 0x40;
    assert_eq!(repr.as_ref(), infinity);
    repr.as_mut()[48] = 1;
    assert!(bool::from(C::from_bytes(&repr).is_none()));
    let mut repr = g.to_bytes();
    hex::decode_to_slice(
        C::Base::MODULUS.trim_start_matches("0x"),
        &mut repr.as_mut()[1..],
    )
    .unwrap();
    assert!(bool::from(C::from_bytes(&repr).is_none()));

    let mut repr = <C::Base as PrimeField>::Repr::default();
    hex::decode_to_slice(C::Base::MODULUS.trim_start_matches("0x"), repr.as_mut()).unwrap();
    repr.as_mut().reverse();
    assert!(bool::from(C::Base::from_repr(repr).is_none()));
}

#[test]
fn tom384_vectors() {
    check::<T384>(super::Fp::from(8), |x, y, z| T384 { x, y, z });
}

#[test]
fn jerry384_vectors() {
    check::<Jerry384>(-crate::jerry384::Fp::from(20), |x, y, z| Jerry384 {
        x,
        y,
        z,
    });
}

#[test]
fn jerry384_encodes_both_finite_points_at_zero_x() {
    let mut repr = Jerry384::identity().to_bytes();
    repr.as_mut()[0] = 0;
    let even = Jerry384::from_bytes(&repr).unwrap();
    assert!(!bool::from(even.is_identity()));
    assert_eq!(even.to_bytes().as_ref(), repr.as_ref());
    repr.as_mut()[0] = 0x80;
    let odd = Jerry384::from_bytes(&repr).unwrap();
    assert_eq!(odd, -even);
    assert_eq!(odd.to_bytes().as_ref(), repr.as_ref());
}
