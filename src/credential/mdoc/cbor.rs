//! Fixed CBOR encoding shared by native and in-circuit mdoc verification.

use nova_snark::frontend::Boolean;

use super::super::super::profile::{COSE_CURVE, FIELD_BYTES};
use super::{DOC_TYPE, ELEMENT_IDENTIFIER, NAMESPACE, PROTECTED};

pub(super) type CircuitByte = [Boolean; 8];

pub(super) trait WireByte: Clone {
  fn constant(value: u8) -> Self;
}

impl WireByte for u8 {
  fn constant(value: u8) -> Self {
    value
  }
}

impl WireByte for CircuitByte {
  fn constant(value: u8) -> Self {
    std::array::from_fn(|i| Boolean::constant(value & (1 << (7 - i)) != 0))
  }
}

pub(super) struct Cbor<T: WireByte>(pub(super) Vec<T>);

impl<T: WireByte> Cbor<T> {
  pub(super) fn new() -> Self {
    Self(Vec::new())
  }

  pub(super) fn head(&mut self, major: u8, value: usize) {
    if value < 24 {
      self.0.push(T::constant((major << 5) | value as u8));
    } else if value <= u8::MAX as usize {
      self
        .0
        .extend([T::constant((major << 5) | 24), T::constant(value as u8)]);
    } else {
      assert!(value <= u16::MAX as usize);
      self.0.push(T::constant((major << 5) | 25));
      self.0.extend((value as u16).to_be_bytes().map(T::constant));
    }
  }

  pub(super) fn text(&mut self, value: &str) {
    self.head(3, value.len());
    self.0.extend(value.bytes().map(T::constant));
  }

  pub(super) fn bytes(&mut self, value: &[T]) {
    self.head(2, value.len());
    self.0.extend_from_slice(value);
  }

  pub(super) fn text_bytes(&mut self, value: &[T]) {
    self.head(3, value.len());
    self.0.extend_from_slice(value);
  }

  pub(super) fn tdate(&mut self, value: &[T]) {
    self.head(6, 0);
    self.text_bytes(value);
  }

  // The fixed-width uint32 head, not the minimal-length form, so the byte layout
  // is independent of the digest ID's magnitude.
  pub(super) fn digest_id(&mut self, value: &[T]) {
    debug_assert_eq!(value.len(), 4);
    self.0.push(T::constant(0x1a));
    self.0.extend_from_slice(value);
  }
}

pub(super) fn tagged<T: WireByte>(encoded: &[T]) -> Vec<T> {
  let mut cbor = Cbor::new();
  cbor.head(6, 24);
  cbor.bytes(encoded);
  cbor.0
}

pub(super) fn item<T: WireByte>(random: &[T], did: &[T], digest_id: &[T]) -> Vec<T> {
  assert_eq!((random.len(), did.len(), digest_id.len()), (16, 32, 4));
  let mut cbor = Cbor::new();
  cbor.head(5, 4);
  cbor.text("digestID");
  cbor.digest_id(digest_id);
  cbor.text("random");
  cbor.bytes(random);
  cbor.text("elementIdentifier");
  cbor.text(ELEMENT_IDENTIFIER);
  cbor.text("elementValue");
  cbor.bytes(did);
  tagged(&cbor.0)
}

pub(super) fn mso<T: WireByte>(
  digest: &[T],
  key_x: &[T],
  key_y: &[T],
  digest_id: &[T],
  signed: &[T],
  valid_from: &[T],
  valid_until: &[T],
) -> Vec<T> {
  assert_eq!(
    (digest.len(), key_x.len(), key_y.len()),
    (32, FIELD_BYTES, FIELD_BYTES)
  );
  assert_eq!(
    (
      digest_id.len(),
      signed.len(),
      valid_from.len(),
      valid_until.len()
    ),
    (4, 20, 20, 20)
  );
  let mut cbor = Cbor::new();
  cbor.head(5, 6);
  cbor.text("version");
  cbor.text("1.0");
  cbor.text("digestAlgorithm");
  cbor.text("SHA-256");
  cbor.text("valueDigests");
  cbor.head(5, 1);
  cbor.text(NAMESPACE);
  cbor.head(5, 1);
  cbor.digest_id(digest_id);
  cbor.bytes(digest);
  cbor.text("deviceKeyInfo");
  cbor.head(5, 1);
  cbor.text("deviceKey");
  cbor.head(5, 4);
  cbor.head(0, 1);
  cbor.head(0, 2);
  cbor.head(1, 0);
  cbor.head(0, COSE_CURVE);
  cbor.head(1, 1);
  cbor.bytes(key_x);
  cbor.head(1, 2);
  cbor.bytes(key_y);
  cbor.text("docType");
  cbor.text(DOC_TYPE);
  cbor.text("validityInfo");
  cbor.head(5, 3);
  cbor.text("signed");
  cbor.tdate(signed);
  cbor.text("validFrom");
  cbor.tdate(valid_from);
  cbor.text("validUntil");
  cbor.tdate(valid_until);
  cbor.0
}

pub(super) fn signature_structure<T: WireByte>(mso: &[T]) -> Vec<T> {
  let mut cbor = Cbor::new();
  cbor.head(4, 4);
  cbor.text("Signature1");
  cbor.bytes(&PROTECTED.map(T::constant));
  cbor.bytes(&[]);
  cbor.bytes(&tagged(mso));
  cbor.0
}
