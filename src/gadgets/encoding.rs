//! Small allocation and selection helpers used by authenticated-tree circuits.

use ff::{PrimeField, PrimeFieldBits};
use nova_snark::frontend::{
  num::AllocatedNum, AllocatedBit, Boolean, ConstraintSystem, SynthesisError,
};

/// Decomposes `value` into exactly `width` little-endian bits, proving `0 <= value < 2^width`.
///
/// Costs `width + 1` constraints; `to_bits_le_strict` would pay for all 256 and discard the rest.
pub fn enforce_bit_width<F, CS>(
  mut cs: CS,
  value: &AllocatedNum<F>,
  width: usize,
) -> Result<Vec<Boolean>, SynthesisError>
where
  F: PrimeField + PrimeFieldBits,
  CS: ConstraintSystem<F>,
{
  if width == 0 || width >= F::NUM_BITS as usize {
    return Err(SynthesisError::Unsatisfiable(
      "requested width is not a proper sub-range of the field".to_owned(),
    ));
  }
  let value_bits = value.get_value().map(|value| value.to_le_bits());
  let bits = (0..width)
    .map(|index| {
      AllocatedBit::alloc(
        cs.namespace(|| format!("bit {index}")),
        value_bits.as_ref().map(|bits| bits[index]),
      )
    })
    .collect::<Result<Vec<_>, _>>()?;
  let mut coefficient = F::ONE;
  let recomposed = bits.iter().fold(
    nova_snark::frontend::LinearCombination::<F>::zero(),
    |lc, bit| {
      let lc = lc + (coefficient, bit.get_variable());
      coefficient = coefficient.double();
      lc
    },
  );
  cs.enforce(
    || "value has the declared bit width",
    |_| recomposed - value.get_variable(),
    |lc| lc + CS::one(),
    |lc| lc,
  );
  Ok(bits.into_iter().map(Boolean::from).collect())
}

/// Allocates bytes as bits in wire order, most-significant bit first within each byte.
pub fn alloc_bytes_be<F, CS>(mut cs: CS, bytes: &[u8]) -> Result<Vec<AllocatedBit>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  bytes
    .iter()
    .enumerate()
    .flat_map(|(i, byte)| {
      (0..8)
        .rev()
        .map(move |bit| (i, bit, (byte >> bit) & 1 == 1))
    })
    .map(|(i, bit, value)| {
      AllocatedBit::alloc(cs.namespace(|| format!("byte {i} bit {bit}")), Some(value))
    })
    .collect()
}

/// Returns the strict unsigned comparison `a < b` for equal-length little-endian bit strings.
pub fn less_than_bits_le<F, CS>(
  mut cs: CS,
  a: &[Boolean],
  b: &[Boolean],
) -> Result<Boolean, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  if a.len() != b.len() {
    return Err(SynthesisError::Unsatisfiable(
      "comparison operands have different lengths".to_owned(),
    ));
  }
  let mut less = Boolean::constant(false);
  for (i, (a, b)) in a.iter().zip(b).enumerate() {
    let different = Boolean::xor(cs.namespace(|| format!("different {i}")), a, b)?;
    less = Boolean::sha256_ch(cs.namespace(|| format!("less {i}")), &different, b, &less)?;
  }
  Ok(less)
}

/// Materializes a Boolean as an allocated bit while preserving its value.
pub fn boolean_to_bit<F, CS>(mut cs: CS, value: &Boolean) -> Result<AllocatedBit, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  if let Boolean::Is(bit) = value {
    return Ok(bit.clone());
  }
  let bit = AllocatedBit::alloc(cs.namespace(|| "materialized bit"), value.get_value())?;
  Boolean::enforce_equal(
    cs.namespace(|| "materialized equality"),
    &Boolean::from(bit.clone()),
    value,
  )?;
  Ok(bit)
}

/// Enforces `value != constant` by exhibiting an inverse for their difference.
pub fn enforce_not_equal_constant<F, CS>(
  mut cs: CS,
  value: &AllocatedNum<F>,
  constant: F,
) -> Result<(), SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  // Zero when the difference is zero, so the system stays constructible and merely unsatisfiable.
  let inverse = AllocatedNum::alloc(cs.namespace(|| "difference inverse"), || {
    let value = value.get_value().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(Option::<F>::from((value - constant).invert()).unwrap_or(F::ZERO))
  })?;
  cs.enforce(
    || "difference from the constant is invertible",
    |lc| lc + value.get_variable() - (constant, CS::one()),
    |lc| lc + inverse.get_variable(),
    |lc| lc + CS::one(),
  );
  Ok(())
}

/// Constrains two allocated field elements to be equal.
pub fn enforce_equal<F, CS>(mut cs: CS, left: &AllocatedNum<F>, right: &AllocatedNum<F>)
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  cs.enforce(
    || "equal",
    |lc| lc + left.get_variable() - right.get_variable(),
    |lc| lc + CS::one(),
    |lc| lc,
  );
}

/// Returns `when_true` if `condition` is one and `when_false` otherwise.
pub fn select_num<F, CS>(
  mut cs: CS,
  condition: &Boolean,
  when_true: &AllocatedNum<F>,
  when_false: &AllocatedNum<F>,
) -> Result<AllocatedNum<F>, SynthesisError>
where
  F: PrimeField,
  CS: ConstraintSystem<F>,
{
  let selected = AllocatedNum::alloc(cs.namespace(|| "selected value"), || {
    let condition = condition
      .get_value()
      .ok_or(SynthesisError::AssignmentMissing)?;
    if condition {
      when_true
        .get_value()
        .ok_or(SynthesisError::AssignmentMissing)
    } else {
      when_false
        .get_value()
        .ok_or(SynthesisError::AssignmentMissing)
    }
  })?;
  cs.enforce(
    || "selected = false + condition * (true - false)",
    |lc| lc + when_true.get_variable() - when_false.get_variable(),
    |_| condition.lc(CS::one(), F::ONE),
    |lc| lc + selected.get_variable() - when_false.get_variable(),
  );
  Ok(selected)
}
