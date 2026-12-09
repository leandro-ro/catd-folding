//! Independent issuance through isomdl for both CATD profiles.
use auth_dict_via_folding::{
  credential::mdoc::{DOC_TYPE, NAMESPACE},
  types::Did,
};
use isomdl::definitions::device_key::cose_key::EC2Curve;

pub struct Issued {
  pub signed_payload: Vec<u8>,
  pub issued_item: Vec<u8>,
  pub mso_bytes: Vec<u8>,
  pub digest_id: u32,
  pub random: [u8; 16],
}

pub fn issue(did: Did, curve: EC2Curve, x: &[u8], y: &[u8]) -> Issued {
  use ciborium::Value;
  use coset::iana::Algorithm;
  use isomdl::{
    cbor::{from_slice, to_vec},
    definitions::{
      device_key::cose_key::{CoseKey, EC2Y},
      issuer_signed::IssuerNamespaces,
      DeviceKeyInfo, DigestAlgorithm, Mso, ValidityInfo,
    },
    issuance::{Mdoc, Namespaces},
  };
  use std::collections::BTreeMap;
  use time::macros::datetime;

  let algorithm = match curve {
    EC2Curve::P256 => Algorithm::ES256,
    EC2Curve::P384 => Algorithm::ES384,
    _ => panic!("unsupported fixture curve"),
  };
  // Issue the profile's document through isomdl's issuance pipeline. The
  // fields of `PreparedMdoc` are private, so recover them by decoding its
  // serialized form into isomdl's own types; serde skips the unnamed fields.
  #[derive(serde::Deserialize)]
  struct IssuedParts {
    mso: Mso,
    namespaces: IssuerNamespaces,
  }

  (0..64)
    .find_map(|_| {
      let mut elements = BTreeMap::new();
      elements.insert("identifier".to_string(), Value::Bytes(did.0.to_vec()));
      let mut namespaces: Namespaces = BTreeMap::new();
      namespaces.insert(NAMESPACE.to_string(), elements);
      let prepared = Mdoc::prepare(
        DOC_TYPE.to_string(),
        namespaces,
        ValidityInfo {
          signed: datetime!(2026 - 01 - 01 0:00 UTC),
          valid_from: datetime!(2026 - 01 - 01 0:00 UTC),
          valid_until: datetime!(2027 - 01 - 01 0:00 UTC),
          expected_update: None,
        },
        DigestAlgorithm::SHA256,
        DeviceKeyInfo {
          device_key: CoseKey::EC2 {
            crv: curve.clone(),
            x: x.to_vec(),
            y: EC2Y::Value(y.to_vec()),
          },
          key_authorizations: None,
          key_info: None,
        },
        algorithm,
        false,
      )
      .unwrap();
      let parts: IssuedParts = from_slice(&to_vec(&prepared).unwrap()).unwrap();
      let item_bytes = parts.namespaces.get(NAMESPACE).unwrap()[0].clone();
      let item = item_bytes.clone().into_inner();
      let digest_id = u32::try_from(i128::from(
        Value::serialized(&item.digest_id)
          .unwrap()
          .as_integer()
          .unwrap(),
      ))
      .unwrap();
      // Only the four-byte digestID encoding is supported.
      if digest_id < u32::from(u16::MAX) + 1 {
        return None;
      }
      Some(Issued {
        signed_payload: prepared.signature_payload().to_vec(),
        issued_item: to_vec(&item_bytes).unwrap(),
        mso_bytes: to_vec(&parts.mso).unwrap(),
        digest_id,
        random: item.random.as_ref().try_into().unwrap(),
      })
    })
    .expect("isomdl drew a short digestID 64 times in a row")
}
