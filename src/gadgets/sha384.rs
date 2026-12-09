//! SHA-384 over byte-aligned message bits in wire order (FIPS 180-4).
use ff::PrimeField;
use nova_snark::frontend::{
  AllocatedBit, Boolean, ConstraintSystem, LinearCombination, SynthesisError,
};

type Word = [Boolean; 64]; // Least significant bit first.

fn constant(n: u64) -> Word {
  std::array::from_fn(|i| Boolean::constant((n >> i) & 1 == 1))
}

fn word_value(word: &Word) -> Option<u64> {
  word
    .iter()
    .rev()
    .try_fold(0, |v, b| Some(v << 1 | u64::from(b.get_value()?)))
}

// Constrain the full integer sum, including its carry. Only the low word feeds the next round.
fn add<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  words: &[&Word],
) -> Result<Word, SynthesisError> {
  let carry_bits = words.len().next_power_of_two().ilog2() as usize;
  assert!(64 + carry_bits <= F::CAPACITY as usize);
  let value = words
    .iter()
    .try_fold(0u128, |v, w| Some(v + u128::from(word_value(w)?)));
  if words
    .iter()
    .all(|w| w.iter().all(|b| matches!(b, Boolean::Constant(_))))
  {
    return Ok(constant(value.unwrap() as u64));
  }
  let sum = (0..64 + carry_bits)
    .map(|i| {
      AllocatedBit::alloc(
        cs.namespace(|| format!("sum bit {i}")),
        value.map(|v| (v >> i) & 1 == 1),
      )
      .map(Boolean::from)
    })
    .collect::<Result<Vec<_>, _>>()?;
  cs.enforce(
    || "integer sum",
    |_| {
      let mut relation = LinearCombination::zero();
      let mut weight = F::ONE;
      for (i, bit) in sum.iter().enumerate() {
        if i < 64 {
          for word in words {
            relation = relation + &word[i].lc(CS::one(), weight);
          }
        }
        relation = relation - &bit.lc(CS::one(), weight);
        weight = weight.double();
      }
      relation
    },
    |lc| lc + CS::one(),
    |lc| lc,
  );
  Ok(std::array::from_fn(|i| sum[i].clone()))
}

fn sigma<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  word: &Word,
  a: usize,
  b: usize,
  c: usize,
  shift: bool,
) -> Result<Word, SynthesisError> {
  let mut out = constant(0);
  for (i, bit) in out.iter_mut().enumerate() {
    let t = Boolean::xor(
      cs.namespace(|| format!("xor {i}")),
      &word[(i + a) % 64],
      &word[(i + b) % 64],
    )?;
    *bit = if shift && i + c >= 64 {
      t
    } else {
      Boolean::xor(
        cs.namespace(|| format!("xor last {i}")),
        &t,
        &word[(i + c) % 64],
      )?
    };
  }
  Ok(out)
}

fn compress<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  state: &mut [Word; 8],
  block: &[Boolean],
  final_block: bool,
) -> Result<(), SynthesisError> {
  let mut schedule: Vec<Word> = block
    .chunks_exact(64)
    .map(|w| std::array::from_fn(|i| w[63 - i].clone()))
    .collect();
  let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state.clone();
  for (i, k) in K.iter().enumerate() {
    let mut cs = cs.namespace(|| format!("round {i}"));
    let mut expanded = None;
    if i >= 16 {
      let s0 = sigma(
        cs.namespace(|| "small sigma 0"),
        &schedule[i - 15],
        1,
        8,
        7,
        true,
      )?;
      let s1 = sigma(
        cs.namespace(|| "small sigma 1"),
        &schedule[i - 2],
        19,
        61,
        6,
        true,
      )?;
      let terms = [schedule[i - 16].clone(), s0, schedule[i - 7].clone(), s1];
      if i < 78 {
        schedule.push(add(
          cs.namespace(|| "schedule"),
          &terms.iter().collect::<Vec<_>>(),
        )?);
      } else {
        // Neither of the last two words feeds another schedule word.
        expanded = Some(terms);
      }
    }
    let s0 = sigma(cs.namespace(|| "big sigma 0"), &a, 28, 34, 39, false)?;
    let s1 = sigma(cs.namespace(|| "big sigma 1"), &e, 14, 18, 41, false)?;
    let mut ch = constant(0);
    let mut maj = constant(0);
    for j in 0..64 {
      ch[j] = Boolean::sha256_ch(cs.namespace(|| format!("choose {j}")), &e[j], &f[j], &g[j])?;
      maj[j] = Boolean::sha256_maj(
        cs.namespace(|| format!("majority {j}")),
        &a[j],
        &b[j],
        &c[j],
      )?;
    }
    let round_constant = constant(*k);
    let mut common = vec![&h, &s1, &ch, &round_constant];
    match &expanded {
      Some(terms) => common.extend(terms.iter()),
      None => common.push(&schedule[i]),
    }
    let mut a_terms = common.clone();
    a_terms.extend([&s0, &maj]);
    let mut e_terms = common;
    e_terms.push(&d);
    if i == 79 {
      a_terms.push(&state[0]);
      e_terms.push(&state[4]);
    }
    let next_a = add(cs.namespace(|| "a"), &a_terms)?;
    let next_e = add(cs.namespace(|| "e"), &e_terms)?;
    [a, b, c, d, e, f, g, h] = [next_a, a, b, c, next_e, e, f, g];
  }
  for (i, (dst, word)) in state.iter_mut().zip([a, b, c, d, e, f, g, h]).enumerate() {
    if i == 0 || i == 4 {
      *dst = word;
    } else if !final_block || i < 6 {
      *dst = add(cs.namespace(|| format!("feed forward {i}")), &[dst, &word])?;
    }
  }
  Ok(())
}

pub(crate) fn sha384<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  bits: &[Boolean],
) -> Result<Vec<Boolean>, SynthesisError> {
  assert_eq!(bits.len() % 8, 0);
  let mut padded = bits.to_vec();
  padded.push(Boolean::constant(true));
  padded.resize(
    (bits.len() + 1 + 128).div_ceil(1024) * 1024 - 128,
    Boolean::constant(false),
  );
  let len = bits.len() as u128;
  padded.extend(
    (0..128)
      .rev()
      .map(|i| Boolean::constant((len >> i) & 1 == 1)),
  );
  let mut state = IV.map(constant);
  for (i, block) in padded.chunks_exact(1024).enumerate() {
    compress(
      cs.namespace(|| format!("block {i}")),
      &mut state,
      block,
      i + 1 == padded.len() / 1024,
    )?;
  }
  Ok(
    state
      .into_iter()
      .take(6)
      .flat_map(|w| w.into_iter().rev())
      .collect(),
  )
}

const IV: [u64; 8] = [
  0xcbbb9d5dc1059ed8,
  0x629a292a367cd507,
  0x9159015a3070dd17,
  0x152fecd8f70e5939,
  0x67332667ffc00b31,
  0x8eb44a8768581511,
  0xdb0c2e0d64f98fa7,
  0x47b5481dbefa4fa4,
];
const K: [u64; 80] = [
  0x428a2f98d728ae22,
  0x7137449123ef65cd,
  0xb5c0fbcfec4d3b2f,
  0xe9b5dba58189dbbc,
  0x3956c25bf348b538,
  0x59f111f1b605d019,
  0x923f82a4af194f9b,
  0xab1c5ed5da6d8118,
  0xd807aa98a3030242,
  0x12835b0145706fbe,
  0x243185be4ee4b28c,
  0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f,
  0x80deb1fe3b1696b1,
  0x9bdc06a725c71235,
  0xc19bf174cf692694,
  0xe49b69c19ef14ad2,
  0xefbe4786384f25e3,
  0x0fc19dc68b8cd5b5,
  0x240ca1cc77ac9c65,
  0x2de92c6f592b0275,
  0x4a7484aa6ea6e483,
  0x5cb0a9dcbd41fbd4,
  0x76f988da831153b5,
  0x983e5152ee66dfab,
  0xa831c66d2db43210,
  0xb00327c898fb213f,
  0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2,
  0xd5a79147930aa725,
  0x06ca6351e003826f,
  0x142929670a0e6e70,
  0x27b70a8546d22ffc,
  0x2e1b21385c26c926,
  0x4d2c6dfc5ac42aed,
  0x53380d139d95b3df,
  0x650a73548baf63de,
  0x766a0abb3c77b2a8,
  0x81c2c92e47edaee6,
  0x92722c851482353b,
  0xa2bfe8a14cf10364,
  0xa81a664bbc423001,
  0xc24b8b70d0f89791,
  0xc76c51a30654be30,
  0xd192e819d6ef5218,
  0xd69906245565a910,
  0xf40e35855771202a,
  0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8,
  0x1e376c085141ab53,
  0x2748774cdf8eeb99,
  0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63,
  0x4ed8aa4ae3418acb,
  0x5b9cca4f7763e373,
  0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc,
  0x78a5636f43172f60,
  0x84c87814a1f0ab72,
  0x8cc702081a6439ec,
  0x90befffa23631e28,
  0xa4506cebde82bde9,
  0xbef9a3f7b2c67915,
  0xc67178f2e372532b,
  0xca273eceea26619c,
  0xd186b8c721c0c207,
  0xeada7dd6cde0eb1e,
  0xf57d4f7fee6ed178,
  0x06f067aa72176fba,
  0x0a637dc5a2c898a6,
  0x113f9804bef90dae,
  0x1b710b35131c471b,
  0x28db77f523047d84,
  0x32caab7b40c72493,
  0x3c9ebe0a15c9bebc,
  0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6,
  0x597f299cfc657e2a,
  0x5fcb6fab3ad6faec,
  0x6c44198c4a475817,
];

#[cfg(test)]
mod tests {
  use super::*;
  use crate::gadgets::encoding::alloc_bytes_be;
  use halo2curves::jerry384::Fp;
  use nova_snark::frontend::test_cs::TestConstraintSystem;
  use sha2::{Digest, Sha384};

  #[test]
  fn matches_rustcrypto_across_padding_boundaries() {
    for len in [0, 111, 112, 127, 128, 129] {
      let mut cs = TestConstraintSystem::<Fp>::new();
      let bytes: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
      let bits: Vec<_> = alloc_bytes_be(cs.namespace(|| "message"), &bytes)
        .unwrap()
        .into_iter()
        .map(Boolean::from)
        .collect();
      let digest = sha384(&mut cs, &bits).unwrap();
      let expected = Sha384::digest(bytes);
      assert_eq!(digest.len(), 384);
      for (i, b) in digest.iter().enumerate() {
        assert_eq!(b.get_value(), Some(expected[i / 8] >> (7 - i % 8) & 1 == 1));
      }
      assert!(cs.is_satisfied());
    }
  }
}

#[cfg(test)]
mod one_step_regressions {
  use super::*;
  use crate::gadgets::encoding::alloc_bytes_be;
  use halo2curves::jerry384::Fp;
  use nova_snark::frontend::test_cs::TestConstraintSystem;
  use sha2::{Digest, Sha384};
  #[test]
  fn padding_and_high_carries_match_and_wrong_digests_fail() {
    for (len, fill) in [
      (0, 0),
      (111, 0xff),
      (112, 0),
      (127, 0xff),
      (128, 0xff),
      (129, 0xff),
      (239, 0xff),
      (240, 0),
      (367, 0),
      (368, 0xff),
      (409, 0xff),
      (409, 0),
      (512, 0xff),
    ] {
      let mut cs = TestConstraintSystem::<Fp>::new();
      let bytes = vec![fill; len];
      let bits = alloc_bytes_be(cs.namespace(|| "input"), &bytes)
        .unwrap()
        .into_iter()
        .map(Boolean::from)
        .collect::<Vec<_>>();
      let out = sha384(cs.namespace(|| "SHA-384"), &bits).unwrap();
      let expected = Sha384::digest(bytes);
      for (i, b) in out.iter().enumerate() {
        assert_eq!(b.get_value(), Some(expected[i / 8] >> (7 - i % 8) & 1 != 0));
      }
      assert!(cs.is_satisfied());
      Boolean::enforce_equal(
        cs.namespace(|| "incorrect digest"),
        &out[383],
        &Boolean::constant(expected[47] & 1 == 0),
      )
      .unwrap_or_else(|_| assert_eq!(len, 0));
      if len != 0 {
        assert!(!cs.is_satisfied());
      }
    }
  }
}
