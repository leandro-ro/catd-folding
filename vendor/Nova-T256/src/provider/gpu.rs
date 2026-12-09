//! Optional local CUDA MSM dispatch; all encodings crossing FFI are canonical.

use ff::PrimeField;
use halo2curves::{
  jerry256::Jerry256Affine,
  jerry384::Jerry384Affine,
  pasta::{PallasAffine, VestaAffine},
  t256::T256Affine,
  t384::T384Affine,
  CurveAffine,
};
use rayon::prelude::*;
use std::{
  any::{Any, TypeId},
  sync::Mutex,
};
use tom_jerry_gpu::{Curve, Msm};

struct Resident {
  bases: Box<dyn Any + Send>,
  len: usize,
  msm: Msm,
}

pub(super) struct GpuContext {
  device: i32,
  resident: Mutex<[[Option<Resident>; 2]; 6]>,
  #[cfg(test)]
  calls: std::sync::atomic::AtomicUsize,
  #[cfg(test)]
  uploads: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for GpuContext {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("GpuContext")
      .field("device", &self.device)
      .finish_non_exhaustive()
  }
}

impl GpuContext {
  pub(super) fn new(device: i32) -> Result<Self, String> {
    tom_jerry_gpu::probe(device)?;
    Ok(Self {
      device,
      resident: Mutex::new(Default::default()),
      #[cfg(test)]
      calls: std::sync::atomic::AtomicUsize::new(0),
      #[cfg(test)]
      uploads: std::sync::atomic::AtomicUsize::new(0),
    })
  }

  fn compute<C: CurveAffine, const S: usize, const P: usize>(
    &self,
    curve: Curve,
    coeffs: &[C::Scalar],
    bases: &[C],
  ) -> Result<C::Curve, String> {
    let scalars: Vec<[u8; S]> = coeffs.par_iter().map(encode_field).collect();
    let mut resident = self
      .resident
      .lock()
      .map_err(|_| "GPU context poisoned by an earlier failure".to_string())?;
    let entries = &mut resident[curve as usize];
    // Keep the largest table when checkpoint rounds use smaller, changing bases.
    let hit = entries.iter().position(|entry| {
      entry
        .as_ref()
        .and_then(|entry| entry.bases.downcast_ref::<Vec<C>>())
        .is_some_and(|cached| {
          if curve == Curve::Tom384 && bases.len() >= 1 << 17 {
            cached.get(..bases.len()).is_some_and(|prefix| {
              prefix
                .par_chunks(4096)
                .zip(bases.par_chunks(4096))
                .all(|(a, b)| a == b)
            })
          } else {
            cached.starts_with(bases)
          }
        })
    });
    let index = hit.unwrap_or_else(|| {
      if entries[0]
        .as_ref()
        .is_none_or(|entry| bases.len() > entry.len)
      {
        0
      } else {
        1
      }
    });
    if hit.is_none() {
      let encoded_bases: Vec<[u8; P]> = bases.iter().map(encode_point).collect();
      entries[index] = Some(Resident {
        msm: Msm::new_sized(curve, self.device, &encoded_bases)?,
        bases: Box::new(bases.to_vec()),
        len: bases.len(),
      });
      #[cfg(test)]
      self
        .uploads
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let output: [u8; P] = entries[index].as_mut().unwrap().msm.msm_sized(&scalars)?;
    #[cfg(test)]
    self
      .calls
      .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    decode_point::<C>(&output)
  }
}

pub(super) fn msm<C: CurveAffine>(
  coeffs: &[C::Scalar],
  bases: &[C],
) -> Option<Result<C::Curve, String>> {
  let point_type = TypeId::of::<C>();
  let curve = if point_type == TypeId::of::<T256Affine>() {
    Curve::Tom
  } else if point_type == TypeId::of::<Jerry256Affine>() {
    Curve::Jerry
  } else if point_type == TypeId::of::<T384Affine>() {
    Curve::Tom384
  } else if point_type == TypeId::of::<Jerry384Affine>() {
    Curve::Jerry384
  } else if point_type == TypeId::of::<PallasAffine>() {
    Curve::Pallas
  } else if point_type == TypeId::of::<VestaAffine>() {
    Curve::Vesta
  } else {
    return None;
  };
  super::execution::with_gpu(|gpu| match curve {
    Curve::Tom384 | Curve::Jerry384 => gpu.compute::<C, 48, 96>(curve, coeffs, bases),
    _ => gpu.compute::<C, 32, 64>(curve, coeffs, bases),
  })
}

pub(super) fn fold_key<C: CurveAffine, S: PrimeField>(
  bases: &[C],
  weights: &[S; 2],
) -> Option<Vec<C>> {
  // Below 256 pairs, CUDA setup and transfer can outweigh the arithmetic saved.
  if bases.len() < 512 || !bases.len().is_multiple_of(2) {
    return None;
  }
  let point_type = TypeId::of::<C>();
  let curve = if point_type == TypeId::of::<T256Affine>() {
    Curve::Tom
  } else if point_type == TypeId::of::<Jerry256Affine>() {
    Curve::Jerry
  } else if point_type == TypeId::of::<T384Affine>() {
    Curve::Tom384
  } else if point_type == TypeId::of::<Jerry384Affine>() {
    Curve::Jerry384
  } else {
    return None;
  };
  super::execution::with_gpu(|gpu| match curve {
    Curve::Tom384 | Curve::Jerry384 => {
      fold_key_sized::<C, S, 48, 96>(curve, gpu.device, bases, weights)
    }
    _ => fold_key_sized::<C, S, 32, 64>(curve, gpu.device, bases, weights),
  })
}

fn fold_key_sized<C: CurveAffine, S: PrimeField, const SCALAR: usize, const POINT: usize>(
  curve: Curve,
  device: i32,
  bases: &[C],
  weights: &[S; 2],
) -> Vec<C> {
  let encoded = bases
    .par_iter()
    .map(encode_point::<C, POINT>)
    .collect::<Vec<_>>();
  let weights = weights.map(|w| encode_field::<S, SCALAR>(&w));
  tom_jerry_gpu::fold_key_sized(curve, device, &encoded, &weights)
    .unwrap_or_else(|error| panic!("GPU IPA key fold failed: {error}"))
    .par_iter()
    .map(|bytes| {
      decode_affine::<C>(bytes).unwrap_or_else(|error| panic!("GPU IPA key fold failed: {error}"))
    })
    .collect()
}

fn encode_field<F: PrimeField, const N: usize>(value: &F) -> [u8; N] {
  // halo2derive PrimeField representations are LE even when inherent to_bytes is BE.
  let bytes: [u8; N] = value
    .to_repr()
    .as_ref()
    .try_into()
    .expect("CUDA scalar width matches the selected curve");
  bytes
}

fn decode_field<F: PrimeField>(bytes: &[u8]) -> Result<F, String> {
  let mut repr = F::Repr::default();
  if bytes.len() != repr.as_ref().len() {
    return Err("invalid GPU field encoding length".to_string());
  }
  repr.as_mut().copy_from_slice(bytes);
  Option::<F>::from(F::from_repr(repr))
    .ok_or_else(|| "GPU returned a non-canonical field coordinate".to_string())
}

fn encode_point<C: CurveAffine, const P: usize>(point: &C) -> [u8; P] {
  let mut bytes = [0u8; P];
  if let Some(coordinates) = Option::<halo2curves::Coordinates<C>>::from(point.coordinates()) {
    bytes[..P / 2].copy_from_slice(coordinates.x().to_repr().as_ref());
    bytes[P / 2..].copy_from_slice(coordinates.y().to_repr().as_ref());
  }
  bytes
}

fn decode_point<C: CurveAffine>(bytes: &[u8]) -> Result<C::Curve, String> {
  decode_affine::<C>(bytes).map(|point| point.to_curve())
}

fn decode_affine<C: CurveAffine>(bytes: &[u8]) -> Result<C, String> {
  let width = <C::Base as PrimeField>::Repr::default().as_ref().len();
  if bytes.len() != 2 * width {
    return Err("invalid GPU point encoding length".into());
  }
  if bytes.iter().all(|&b| b == 0) {
    return Ok(C::identity());
  }
  let x = decode_field::<C::Base>(&bytes[..width])?;
  let y = decode_field::<C::Base>(&bytes[width..])?;
  Option::<C>::from(C::from_xy(x, y))
    .ok_or_else(|| "GPU returned a point outside the selected curve".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::provider::execution::ProverExecution;
  use ff::Field;
  use halo2curves::group::{Curve as _, Group};

  fn check_ipa_key_fold<C: CurveAffine>(gpu: &ProverExecution, mut bases: Vec<C>, s: C::Scalar) {
    let n = bases.len() / 2;
    bases[0] = C::identity();
    bases[n + 1] = -bases[1];
    bases[n + 2] = C::identity();
    for weights in [
      [C::Scalar::ONE, C::Scalar::ONE],
      [C::Scalar::ZERO, C::Scalar::ONE],
      [s, s.invert().unwrap()],
    ] {
      let expected = bases[..n]
        .iter()
        .zip(&bases[n..])
        .map(|(left, right)| (*left * weights[0] + *right * weights[1]).to_affine())
        .collect::<Vec<_>>();
      assert_eq!(gpu.run(|| fold_key(&bases, &weights)).unwrap(), expected);
    }
  }

  #[test]
  #[ignore = "requires a CUDA device"]
  fn gpu_ipa_key_fold_256_matches_cpu() {
    fn check<C: CurveAffine>(gpu: &ProverExecution) {
      let generator = C::generator().to_curve();
      let mut point = C::Curve::identity();
      let bases = (0..2 * 257)
        .map(|_| {
          point += generator;
          point.to_affine()
        })
        .collect();
      check_ipa_key_fold(gpu, bases, -C::Scalar::from(29));
    }

    let gpu = ProverExecution::cuda(4, 0).unwrap();
    check::<T256Affine>(&gpu);
    check::<Jerry256Affine>(&gpu);
  }

  #[test]
  #[ignore = "requires a CUDA device"]
  fn gpu_ipa_key_fold_matches_cpu() {
    fn check<C: CurveAffine>(gpu: &ProverExecution) {
      let s = C::Scalar::from(2).pow_vartime([380]) + C::Scalar::from(29);
      check_ipa_key_fold(gpu, vec![C::generator(); 2 * 257], s);
    }

    let gpu = ProverExecution::cuda(4, 0).unwrap();
    check::<T384Affine>(&gpu);
    check::<Jerry384Affine>(&gpu);
  }

  #[test]
  fn gpu_wire_encodings_are_canonical_little_endian() {
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(encode_field(&halo2curves::t256::Fp::ONE), one);
    assert_eq!(encode_field(&halo2curves::secp256r1::Fp::ONE), one);
    assert_eq!(
      decode_field::<halo2curves::t256::Fp>(&one).unwrap(),
      halo2curves::t256::Fp::ONE
    );
    assert_eq!(
      decode_field::<halo2curves::secp256r1::Fp>(&one).unwrap(),
      halo2curves::secp256r1::Fp::ONE
    );
    assert!(decode_point::<T256Affine>(&[255; 64]).is_err());
    assert!(decode_point::<Jerry256Affine>(&[255; 64]).is_err());
    let mut off_curve = [0u8; 64];
    off_curve[0] = 1;
    assert!(decode_point::<T256Affine>(&off_curve).is_err());
    assert!(decode_point::<Jerry256Affine>(&off_curve).is_err());
    assert_eq!(
      decode_point::<T256Affine>(&[0; 64]).unwrap(),
      halo2curves::t256::T256::identity()
    );
    assert_eq!(
      decode_point::<Jerry256Affine>(&[0; 64]).unwrap(),
      halo2curves::jerry256::Jerry256::identity()
    );
  }

  #[test]
  fn wide_gpu_encodings_reject_mismatched_sizes_and_noncanonical_values() {
    let mut one = [0; 48];
    one[0] = 1;
    assert_eq!(encode_field(&halo2curves::t384::Fp::ONE), one);
    assert_eq!(encode_field(&halo2curves::jerry384::Fp::ONE), one);
    assert!(decode_point::<T384Affine>(&[0; 64]).is_err());
    assert!(decode_point::<Jerry384Affine>(&[255; 96]).is_err());
    assert!(Msm::new(Curve::Tom384, 0, &[]).is_err());
    assert!(Msm::new_sized::<96>(Curve::Jerry, 0, &[]).is_err());
    assert!(tom_jerry_gpu::fold_key_sized(Curve::Tom, 0, &[[0; 96]; 2], &[[0; 32]; 2]).is_err());
    assert!(tom_jerry_gpu::fold_key_sized(Curve::Tom, 0, &[[0; 64]; 2], &[[0; 48]; 2]).is_err());
    assert!(tom_jerry_gpu::fold_key_sized(Curve::Tom, 0, &[[0; 64]; 1], &[[0; 32]; 2]).is_err());
  }

  fn compare<C: CurveAffine, const S: usize, const P: usize>(gpu: &ProverExecution, curve: Curve) {
    let c = C::Scalar::from(2).pow_vartime([200]) + C::Scalar::from(7);
    let mut point = C::Curve::identity();
    // Cross the wide-block launch threshold for Tom-384.
    let npoints = if curve == Curve::Tom384 {
      (1 << 17) + 1
    } else {
      65537
    };
    let points: Vec<_> = (0..npoints)
      .map(|_| {
        point += C::generator();
        point
      })
      .collect();
    let mut bases = vec![C::identity(); points.len()];
    C::Curve::batch_normalize(&points, &mut bases);
    // These pairs of generator multiples produced off-curve affine points
    // when adjacent GPU lanes normalized the shift by 192 bits.
    let failing_pair = match curve {
      Curve::Tom => Some([45_839, 35_860]),
      Curve::Jerry => Some([24_467, 7_954]),
      _ => None,
    };
    if let Some(multiples) = failing_pair {
      let pair = multiples.map(|n: usize| bases[n - 1]);
      let mut msm = Msm::new_sized(curve, 0, &pair.map(|p| encode_point::<_, P>(&p))).unwrap();
      let shift = C::Scalar::from(2).pow_vartime([192]);
      for (lane, base) in pair.iter().enumerate() {
        let mut coeffs = [C::Scalar::ZERO; 2];
        coeffs[lane] = shift;
        let output: [u8; P] = msm
          .msm_sized(&coeffs.map(|s| encode_field::<_, S>(&s)))
          .unwrap();
        assert_eq!(decode_point::<C>(&output).unwrap(), base.to_curve() * shift);
      }
    }
    let scalars: Vec<_> = (0..npoints)
      .map(|i| c + C::Scalar::from(i as u64))
      .collect();
    for (n, expected_uploads) in [(4095, 0), (4096, 1), (4097, 1), (4096, 0)] {
      let (calls_before, uploads_before) = gpu.run(|| {
        super::super::execution::with_gpu(|gpu| {
          (
            gpu.calls.load(std::sync::atomic::Ordering::Relaxed),
            gpu.uploads.load(std::sync::atomic::Ordering::Relaxed),
          )
        })
        .unwrap()
      });
      let expected_scalar = scalars[..n]
        .iter()
        .enumerate()
        .fold(C::Scalar::ZERO, |sum, (i, s)| {
          sum + C::Scalar::from(i as u64 + 1) * s
        });
      let expected = C::generator() * expected_scalar;
      assert_eq!(
        ProverExecution::normal().run(|| crate::provider::msm::msm(&scalars[..n], &bases[..n])),
        expected
      );
      assert_eq!(
        gpu.run(|| crate::provider::msm::msm(&scalars[..n], &bases[..n])),
        expected
      );
      let (calls_after, uploads_after) = gpu.run(|| {
        super::super::execution::with_gpu(|gpu| {
          (
            gpu.calls.load(std::sync::atomic::Ordering::Relaxed),
            gpu.uploads.load(std::sync::atomic::Ordering::Relaxed),
          )
        })
        .unwrap()
      });
      assert_eq!(calls_after - calls_before, usize::from(n >= 4096));
      assert_eq!(uploads_after - uploads_before, expected_uploads);
    }
    // Exercise both sides of the large-bucket cutoff with distinct bases and signs.
    for occupied in [7usize, 8, 9, 31, 32, 33, 255, 256, 257, 383, 4096] {
      for scalar in [c, -c] {
        let mut coefficients = vec![C::Scalar::ZERO; 4096];
        coefficients[..occupied].fill(scalar);
        let expected =
          C::generator() * (scalar * C::Scalar::from((occupied * (occupied + 1) / 2) as u64));
        assert_eq!(
          gpu
            .run(|| super::msm(&coefficients, &bases[..4096]))
            .unwrap()
            .unwrap(),
          expected
        );
      }
    }
    let repeated = vec![C::generator(); 4096];
    let mut mixed_bases = repeated.clone();
    mixed_bases[0] = C::identity();
    mixed_bases[1] = -C::generator();
    let mut mixed_scalars = vec![C::Scalar::ZERO; 4096];
    mixed_scalars[..4].fill(c);
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&mixed_scalars, &mixed_bases)),
      C::generator() * c,
    );
    mixed_scalars.fill(C::Scalar::ZERO);
    mixed_scalars[..3].copy_from_slice(&[-C::Scalar::ONE, C::Scalar::ONE, C::Scalar::from(7)]);
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&mixed_scalars, &repeated)),
      C::generator() * C::Scalar::from(7),
    );
    let mut boundaries = vec![C::Scalar::ZERO, C::Scalar::ONE, -C::Scalar::ONE];
    for bit in (1..S as u64 * 8).filter(|b| b % 32 == 31 || b % 32 == 0) {
      let power = C::Scalar::from(2).pow_vartime([bit]);
      boundaries.extend([power - C::Scalar::ONE, power, power + C::Scalar::ONE]);
    }
    for &scalar in &boundaries {
      let coefficients = vec![scalar; 4096];
      let direct = gpu.run(|| super::msm(&coefficients, &repeated));
      assert_eq!(
        direct
          .expect("supported curve must dispatch to the GPU")
          .unwrap(),
        C::generator() * (scalar * C::Scalar::from(4096)),
      );
    }
    let cancel: Vec<_> = (0..4096).map(|i| if i % 2 == 0 { c } else { -c }).collect();
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&cancel, &repeated)),
      C::Curve::identity()
    );
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&vec![C::Scalar::ZERO; 4096], &repeated)),
      C::Curve::identity()
    );
    let mut changed = vec![C::identity(); 4096];
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&vec![c; 4096], &changed)),
      C::Curve::identity()
    );
    let uploads_before = gpu.run(|| {
      super::super::execution::with_gpu(|gpu| {
        gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
      })
      .unwrap()
    });
    // Change contents in the same allocation to reject pointer-only cache keys.
    changed.fill((C::generator() * C::Scalar::from(3)).to_affine());
    assert_eq!(
      gpu.run(|| crate::provider::msm::msm(&vec![c; 4096], &changed)),
      C::generator() * (c * C::Scalar::from(3 * 4096))
    );
    let uploads_after = gpu.run(|| {
      super::super::execution::with_gpu(|gpu| {
        gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
      })
      .unwrap()
    });
    assert_eq!(uploads_after - uploads_before, 1);

    // Direct dispatch exercises partial GPU warps, including mixed identity lanes.
    let mut small_bases = bases[..33].to_vec();
    small_bases[1] = C::identity();
    small_bases[2] = -small_bases[2];
    let small_scalars: Vec<_> = (0..33).map(|i| boundaries[i % boundaries.len()]).collect();
    for n in [1, 2, 31, 32, 33] {
      let expected = small_scalars[..n]
        .iter()
        .zip(&small_bases[..n])
        .fold(C::Curve::identity(), |sum, (scalar, base)| {
          sum + base.to_curve() * *scalar
        });
      assert_eq!(
        gpu
          .run(|| super::msm(&small_scalars[..n], &small_bases[..n]))
          .expect("direct GPU dispatch")
          .unwrap(),
        expected,
      );
    }

    // One handle grows scratch, reuses shorter prefixes, then returns to full size.
    let encoded_bases: Vec<[u8; P]> = bases.iter().map(encode_point).collect();
    let mut raw = Msm::new_sized(curve, 0, &encoded_bases).unwrap();
    for n in [1usize, 4097, 65537, 33, 32768, 65537, 1] {
      let coefficients: Vec<_> = (0..n).map(|i| boundaries[i % boundaries.len()]).collect();
      let encoded: Vec<[u8; S]> = coefficients.iter().map(encode_field).collect();
      let expected = coefficients
        .iter()
        .enumerate()
        .fold(C::Scalar::ZERO, |sum, (i, s)| {
          sum + C::Scalar::from(i as u64 + 1) * s
        });
      assert_eq!(
        decode_point::<C>(&raw.msm_sized::<S, P>(&encoded).unwrap()).unwrap(),
        C::generator() * expected
      );
    }

    // Exercise a larger MSM with full-width scalars, then reuse its shorter prefix.
    let scalars: Vec<_> = (0..bases.len())
      .map(|i| boundaries[i % boundaries.len()])
      .collect();
    let mut previous_uploads = gpu.run(|| {
      super::super::execution::with_gpu(|gpu| {
        gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
      })
      .unwrap()
    });
    for (n, expected_uploads) in [(npoints, 1), (npoints - 1, 0), (4097, 0)] {
      let expected_scalar = scalars[..n]
        .iter()
        .enumerate()
        .fold(C::Scalar::ZERO, |sum, (i, scalar)| {
          sum + C::Scalar::from(i as u64 + 1) * scalar
        });
      assert_eq!(
        gpu
          .run(|| super::msm(&scalars[..n], &bases[..n]))
          .expect("large-key case must dispatch to the GPU")
          .unwrap(),
        C::generator() * expected_scalar,
      );
      let uploads = gpu.run(|| {
        super::super::execution::with_gpu(|gpu| {
          gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
        })
        .unwrap()
      });
      assert_eq!(uploads - previous_uploads, expected_uploads);
      previous_uploads = uploads;
    }
    let before = gpu.run(|| {
      super::super::execution::with_gpu(|gpu| {
        gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
      })
      .unwrap()
    });
    for n in [8192, 4096] {
      let changed = vec![C::generator(); n];
      let coeffs = vec![c; n];
      assert_eq!(
        gpu.run(|| super::msm(&coeffs, &changed)).unwrap().unwrap(),
        C::generator() * (c * C::Scalar::from(n as u64))
      );
    }
    let expected = scalars
      .iter()
      .enumerate()
      .fold(C::Scalar::ZERO, |sum, (i, s)| {
        sum + C::Scalar::from(i as u64 + 1) * s
      });
    assert_eq!(
      gpu.run(|| super::msm(&scalars, &bases)).unwrap().unwrap(),
      C::generator() * expected
    );
    let after = gpu.run(|| {
      super::super::execution::with_gpu(|gpu| {
        gpu.uploads.load(std::sync::atomic::Ordering::Relaxed)
      })
      .unwrap()
    });
    assert_eq!(
      after - before,
      1,
      "smaller temporary tables must not evict the largest table"
    );
  }

  // The committed Sage result is independent of the Rust and Sppark group formulas.
  fn check_384_vector<C: CurveAffine>(gpu: &ProverExecution, name: &str) {
    let g = C::generator().to_curve();
    let bases = [
      C::generator(),
      g.double().to_affine(),
      (g.double() + g).to_affine(),
      C::identity(),
    ];
    let two = C::Scalar::from(2);
    let scalars = [
      two.pow_vartime([383]) + C::Scalar::from(7),
      -two,
      two.pow_vartime([319]) + C::Scalar::ONE,
      C::Scalar::from(4),
    ];
    let actual = gpu
      .run(|| super::msm(&scalars, &bases))
      .unwrap()
      .unwrap()
      .to_affine();
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
      "../../vendor/halo2curves/src/t384/vectors.json"
    ))
    .unwrap();
    let mut expected = Vec::new();
    for xy in fixtures[name]["msm"].as_array().unwrap() {
      let mut be = hex::decode(xy.as_str().unwrap()).unwrap();
      be.reverse();
      expected.extend(be);
    }
    assert_eq!(encode_point::<_, 96>(&actual).as_slice(), expected);
  }

  #[test]
  #[ignore = "requires a CUDA device; run explicitly with --features gpu"]
  fn gpu_msm_matches_cpu_and_independent_oracles() {
    let gpu = ProverExecution::cuda(4, 0).unwrap();
    assert_eq!(gpu.gpu_device(), Some(0));
    compare::<T256Affine, 32, 64>(&gpu, Curve::Tom);
    compare::<Jerry256Affine, 32, 64>(&gpu, Curve::Jerry);
    check_384_vector::<T384Affine>(&gpu, "t384");
    check_384_vector::<Jerry384Affine>(&gpu, "jerry384");
    compare::<T384Affine, 48, 96>(&gpu, Curve::Tom384);
    compare::<Jerry384Affine, 48, 96>(&gpu, Curve::Jerry384);
    compare::<PallasAffine, 32, 64>(&gpu, Curve::Pallas);
    compare::<VestaAffine, 32, 64>(&gpu, Curve::Vesta);
    gpu.run(|| {
      assert!(super::super::execution::with_gpu(|_| ()).is_some());
      ProverExecution::normal().run(|| {
        assert!(super::super::execution::with_gpu(|_| ()).is_none());
        assert!(
          rayon::broadcast(|_| super::super::execution::with_gpu(|_| ()).is_none())
            .into_iter()
            .all(|v| v)
        );
      });
      assert!(super::super::execution::with_gpu(|_| ()).is_some());
    });
    assert_eq!(ProverExecution::normal().gpu_device(), None);
  }
}
