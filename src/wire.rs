//! Protocol byte types shared by holders, issuers, operators, and clients.

use core::fmt;

/// A 32-byte identifier. The dictionary key is its domain-separated hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Did(pub [u8; 32]);

/// An opaque 32-byte end-to-end encryption public key stored by the key-transparency application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct E2eeKey(pub [u8; 32]);

/// A secret 128-bit salt sampled by the holder and reused for one entry in one deployment.
pub type CredentialSalt = [u8; 16];

/// Errors returned by the prototype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDictError {
  /// A credential was absent where one was required, or did not certify the claimed pair.
  MalformedCredential,
  /// A public key, signature, or field encoding was non-canonical.
  InvalidEncoding,
  /// A credential or holder signature failed verification.
  InvalidSignature,
  /// The identifier already has an entry.
  AlreadyWritten,
  /// The identifier has never been written.
  NeverWritten,
  /// A commitment opening or transition was invalid.
  InvalidCommitment,
  /// The dictionary has no free position left.
  CapacityExhausted,
  /// A version or state counter could not be incremented safely.
  CounterExhausted,
  /// A recursive or compressed proof operation failed.
  Proof(String),
  /// A state or head did not belong to this deployment.
  InvalidHead,
  /// An accepted checkpoint does not contain the requested record.
  Unconfirmed,
}

impl fmt::Display for AuthDictError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::MalformedCredential => f.write_str("missing or malformed credential"),
      Self::InvalidEncoding => f.write_str("invalid canonical encoding"),
      Self::InvalidSignature => f.write_str("invalid signature"),
      Self::AlreadyWritten => f.write_str("identifier already has an entry"),
      Self::NeverWritten => f.write_str("identifier has never been written"),
      Self::InvalidCommitment => f.write_str("invalid commitment opening or transition"),
      Self::CapacityExhausted => f.write_str("dictionary capacity exhausted"),
      Self::CounterExhausted => f.write_str("counter exhausted"),
      Self::Proof(reason) => write!(f, "proof error: {reason}"),
      Self::InvalidHead => f.write_str("state does not belong to this deployment"),
      Self::Unconfirmed => f.write_str("accepted checkpoint does not contain the requested record"),
    }
  }
}

impl std::error::Error for AuthDictError {}
