//! A port of `calc_round_numbers.py`
//! <https://extgit.iaik.tugraz.at/krypto/hadeshash/-/blob/9d80ec0473ad7cde5a12f3aac46439ad0da68c0a/code/scripts/calc_round_numbers.py>
//! from Python2 to Rust for a (roughly) 256-bit prime field (e.g. BLS12-381's scalar field) and
//! 128-bit security level. General-alpha inequalities follow
//! <https://github.com/daira/pasta-hadeshash/blob/master/code/calc_round_numbers.py>.

// Deployed quintic parameters used 256 bits even for 254- and 255-bit fields.
const LEGACY_PRIME_BITLEN: usize = 256;

// Security level (in bits), denoted `M` in the Poseidon paper.
const M: usize = 128;

// The number of S-boxes (also called the "cost") given by equation (14) in the Poseidon paper:
// `cost = t * R_F + R_P`.
#[inline]
const fn n_sboxes(t: usize, rf: usize, rp: usize) -> usize {
  t * rf + rp
}

// Returns the legacy round numbers for a given width `t`. Here, the `security_margin` parameter does
// not indicate that we are calculating the `R_F` and `R_P` for the strengthened round numbers.
pub(super) fn legacy_calc_round_numbers(t: usize, security_margin: bool) -> (usize, usize) {
  let mut rf = 0;
  let mut rp = 0;
  let mut n_sboxes_min = usize::MAX;

  for mut rf_test in (2..=1000).step_by(2) {
    for mut rp_test in 4..200 {
      if legacy_round_numbers_are_secure(t, rf_test, rp_test) {
        if security_margin {
          rf_test += 2;
          rp_test = (1.075 * rp_test as f32).ceil() as usize;
        }
        let n_sboxes = n_sboxes(t, rf_test, rp_test);
        if n_sboxes < n_sboxes_min || (n_sboxes == n_sboxes_min && rf_test < rf) {
          rf = rf_test;
          rp = rp_test;
          n_sboxes_min = n_sboxes;
        }
      }
    }
  }

  (rf, rp)
}

// Returns `true` if the provided round numbers satisfy the legacy security inequalities.
fn legacy_round_numbers_are_secure(t: usize, rf: usize, rp: usize) -> bool {
  let (rp, t, n, m) = (rp as f32, t as f32, LEGACY_PRIME_BITLEN as f32, M as f32);
  let rf_stat = if m <= (n - 3.0) * (t + 1.0) {
    6.0
  } else {
    10.0
  };
  let rf_interp = 0.43 * m + t.log2() - rp;
  let rf_grob_1 = 0.21 * n - rp;
  let rf_grob_2 = (0.14 * n - 1.0 - rp) / (t - 1.0);
  let rf_max = [rf_stat, rf_interp, rf_grob_1, rf_grob_2]
    .iter()
    .map(|rf| rf.ceil() as usize)
    .max()
    .unwrap();
  rf >= rf_max
}

pub(crate) fn calc_round_numbers(
  t: usize,
  alpha: usize,
  field_bits: u32,
  security_margin: bool,
) -> (usize, usize) {
  assert!(alpha >= 3 && alpha % 2 == 1);
  let mut rf = 0;
  let mut rp = 0;
  let mut n_sboxes_min = usize::MAX;

  for rf_test in (4..100).step_by(2) {
    for rp_test in 1..500 {
      if round_numbers_are_secure(t, rf_test, rp_test, alpha, field_bits) {
        let (candidate_rf, candidate_rp) = if security_margin {
          (rf_test + 2, (1.075 * rp_test as f64).ceil() as usize)
        } else {
          (rf_test, rp_test)
        };
        let n_sboxes = n_sboxes(t, candidate_rf, candidate_rp);
        if n_sboxes < n_sboxes_min || (n_sboxes == n_sboxes_min && candidate_rf < rf) {
          rf = candidate_rf;
          rp = candidate_rp;
          n_sboxes_min = n_sboxes;
        }
      }
    }
  }

  (rf, rp)
}

fn round_numbers_are_secure(t: usize, rf: usize, rp: usize, alpha: usize, field_bits: u32) -> bool {
  let (p_bits, t, alpha, m, rp) = (
    f64::from(field_bits),
    t as f64,
    alpha as f64,
    M as f64,
    rp as f64,
  );
  let log_alpha_2 = 2f64.log(alpha);
  let rf_stat = if m <= (p_bits - (alpha - 1.0) / 2.0).floor() * (t + 1.0) {
    6.0
  } else {
    10.0
  };
  let rf_interp = 1.0 + (log_alpha_2 * m.min(p_bits)).ceil() + t.log(alpha).ceil() - rp;
  let rf_grob_1 = 1.0 + log_alpha_2 * (m / 3.0).min(p_bits / 2.0) - rp;
  let rf_grob_2 = t - 1.0 + (log_alpha_2 * m / (t + 1.0)).min(log_alpha_2 * p_bits / 2.0) - rp;
  let rf_max = [rf_stat, rf_interp, rf_grob_1, rf_grob_2]
    .into_iter()
    .map(f64::ceil)
    .fold(0.0, f64::max);
  rf as f64 >= rf_max
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reference_round_numbers() {
    for (alpha, expected) in [
      (5, [(8, 56), (8, 56), (8, 57), (8, 57)]),
      (7, [(8, 46), (8, 46), (8, 46), (8, 47)]),
    ] {
      for (t, expected) in [3, 5, 6, 25].into_iter().zip(expected) {
        assert_eq!(calc_round_numbers(t, alpha, 256, true), expected);
      }
    }
  }
}
