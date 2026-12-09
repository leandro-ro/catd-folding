//! The public state the folding chain carries.

use super::super::profile::Fp;

use super::super::{encoding::fp_to_be_bytes, types::AuthDictError};

/// Number of field elements in the public state.
pub const STATE_ARITY: usize = 5;

/// The proven state of the directory: every step preserves `delta` and `issuer_commitment`, and
/// `history_hash` accumulates the dictionary commitments selected for publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
  /// Deployment identifier.
  pub delta: Fp,
  /// Commitment to the configured issuer key, denoted `rho_I`.
  pub issuer_commitment: Fp,
  /// Current dictionary commitment.
  pub root: Fp,
  /// Number of identifiers written at least once.
  pub entry_count: u64,
  /// History commitment over the published dictionary commitments, denoted `historyHash`.
  pub history_hash: Fp,
}

impl State {
  /// Encodes this state in the order the step circuit consumes.
  pub fn to_fields(self) -> [Fp; STATE_ARITY] {
    [
      self.delta,
      self.issuer_commitment,
      self.root,
      Fp::from(self.entry_count),
      self.history_hash,
    ]
  }

  /// Decodes a state, rejecting a counter that is not a `u64`.
  pub fn from_fields(fields: &[Fp]) -> Result<Self, AuthDictError> {
    let fields: [Fp; STATE_ARITY] = fields
      .try_into()
      .map_err(|_| AuthDictError::InvalidEncoding)?;
    Ok(Self {
      delta: fields[0],
      issuer_commitment: fields[1],
      root: fields[2],
      entry_count: field_to_u64(fields[3])?,
      history_hash: fields[4],
    })
  }
}

fn field_to_u64(value: Fp) -> Result<u64, AuthDictError> {
  let bytes = fp_to_be_bytes(&value);
  if bytes[..bytes.len() - 8].iter().any(|byte| *byte != 0) {
    return Err(AuthDictError::InvalidEncoding);
  }
  Ok(u64::from_be_bytes(
    bytes[bytes.len() - 8..]
      .try_into()
      .expect("slice has 8 bytes"),
  ))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn states_round_trip_and_reject_wide_counters() {
    let state = State {
      delta: Fp::from(1),
      issuer_commitment: Fp::from(2),
      root: Fp::from(3),
      entry_count: 4,
      history_hash: Fp::from(5),
    };
    let mut fields = state.to_fields();
    assert_eq!(State::from_fields(&fields).unwrap(), state);
    fields[3] = -Fp::from(1);
    assert_eq!(
      State::from_fields(&fields),
      Err(AuthDictError::InvalidEncoding)
    );
  }
}
