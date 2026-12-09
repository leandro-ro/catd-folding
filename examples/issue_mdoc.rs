//! Generates an mdoc through `isomdl` and checks it against the local profile.
//!
//! Run with:
//!
//! ```sh
//! cargo run --release --example issue_mdoc
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use auth_dict_via_folding::suite384::{
  credential::mdoc::{MinimalMdocCredential, ValidityDates, DOC_TYPE, NAMESPACE},
  types::{Did, P384PublicKey},
};
use ciborium::Value;
use coset::{iana::Algorithm, CoseSign1Builder, HeaderBuilder};
use isomdl::{
  cbor::{from_slice, to_vec},
  cose::MaybeTagged,
  definitions::{
    device_key::cose_key::{CoseKey, EC2Curve, EC2Y},
    helpers::Tag24,
    issuer_signed::{IssuerNamespaces, IssuerSigned},
    DeviceKeyInfo, DigestAlgorithm, Mso, ValidityInfo,
  },
  issuance::{Mdoc, Namespaces},
};
use p384::ecdsa::{signature::Signer, Signature, SigningKey};
use serde::{Deserialize, Serialize};
use time::macros::datetime;

/// The fields of `PreparedMdoc` this example reads; serde skips the rest.
#[derive(Deserialize)]
struct IssuedParts {
  mso: Mso,
  namespaces: IssuerNamespaces,
}

/// An issuance-time document: isomdl's `Document` requires `deviceSigned`,
/// which only exists once the document is presented, so `IssuerSigned` is
/// wrapped directly instead.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedDocument {
  doc_type: String,
  issuer_signed: IssuerSigned,
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn diag(bytes: &[u8]) -> String {
  cbor_diag::parse_bytes(bytes).unwrap().to_diag_pretty()
}

fn main() {
  let issuer = SigningKey::from_slice(&[1u8; 48]).unwrap();
  let holder = SigningKey::from_slice(&[2u8; 48]).unwrap();
  let did = Did(*b"auth-dict example identifier!!!!");
  let credential_key = P384PublicKey::from(holder.verifying_key());

  // Issue the document through isomdl's issuance pipeline.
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
        crv: EC2Curve::P384,
        x: credential_key.x.to_vec(),
        y: EC2Y::Value(credential_key.y.to_vec()),
      },
      key_authorizations: None,
      key_info: None,
    },
    Algorithm::ES384,
    false,
  )
  .unwrap();
  let signed_payload = prepared.signature_payload().to_vec();
  let signature: Signature = issuer.try_sign(&signed_payload).unwrap();
  let signature_bytes = signature.to_bytes();

  // Recover the isomdl-encoded IssuerSignedItemBytes and MSO, typed.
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
  let random: [u8; 16] = item.random.as_ref().try_into().unwrap();
  let mso_bytes = to_vec(&parts.mso).unwrap();

  let credential = MinimalMdocCredential {
    did,
    credential_key,
    random,
    digest_id,
    validity: ValidityDates::fixed(),
    issuer_signature: signature.into(),
  };
  assert_eq!(
    credential.issuer_signed_item_bytes(),
    to_vec(&item_bytes).unwrap()
  );
  assert_eq!(credential.mso_bytes(), mso_bytes);
  assert_eq!(credential.signature_structure(), signed_payload);

  // Assemble the issued document. `issuerAuth` is an untagged COSE_Sign1 whose
  // payload is the tag-24-wrapped MSO and whose issuer key is pinned by the deployment.
  let document = IssuedDocument {
    doc_type: DOC_TYPE.to_string(),
    issuer_signed: IssuerSigned {
      namespaces: Some(parts.namespaces),
      issuer_auth: MaybeTagged::new(
        false,
        CoseSign1Builder::new()
          .protected(HeaderBuilder::new().algorithm(Algorithm::ES384).build())
          .payload(to_vec(&Tag24::new(&parts.mso).unwrap()).unwrap())
          .signature(signature_bytes.to_vec())
          .build(),
      ),
    },
  };
  let document_bytes = to_vec(&document).unwrap();

  let issuer_point = issuer.verifying_key().to_encoded_point(false);
  let cred_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("cred");
  fs::create_dir_all(&cred_dir).unwrap();
  fs::write(cred_dir.join("minimal-mdoc.cbor"), &document_bytes).unwrap();
  fs::write(
    cred_dir.join("minimal-mdoc.md"),
    format!(
      "# Minimal mdoc credential\n\
       \n\
       An ISO/IEC 18013-5 mobile document issued through the `isomdl` issuance\n\
       pipeline (SpruceID) under the profile the circuit verifies: one\n\
       `IssuerSignedItemBytes` carrying a 32-byte `identifier`, a 16-byte random\n\
       salt, and the digest ID below in namespace `{NAMESPACE}`; the MSO binds\n\
       its SHA-256 digest, an EC2/P-384 `deviceKey`, `version` `1.0`, digest\n\
       algorithm `SHA-256`, `docType` `{DOC_TYPE}`, and tag-0 validity dates.\n\
       The `issuerAuth` COSE_Sign1 signs `SHA-384` of the `Sig_structure`\n\
       (protected `alg = ES384`, empty external AAD, tag-24-wrapped MSO payload)\n\
       with the pinned issuer key below. Regenerate with\n\
       `cargo run --example issue_mdoc` (salt and digest ID are redrawn).\n\
       \n\
       | field | value |\n\
       |---|---|\n\
       | docType | `{DOC_TYPE}` |\n\
       | namespace | `{NAMESPACE}` |\n\
       | elementIdentifier | `identifier` |\n\
       | digestID | `{digest_id}` |\n\
       | random | `{}` |\n\
       | elementValue (identifier) | `{}` |\n\
       | deviceKey x | `{}` |\n\
       | deviceKey y | `{}` |\n\
       | signed | `{}` |\n\
       | validFrom | `{}` |\n\
       | validUntil | `{}` |\n\
       | issuer key x | `{}` |\n\
       | issuer key y | `{}` |\n\
       | issuer signature | `{}` |\n\
       \n\
       ## CBOR diagnostic notation\n\
       \n\
       The document, with the two tag-24 payloads shown as hex and expanded\n\
       in the sections below:\n\
       \n\
       ```cbor\n\
       {}\n\
       ```\n\
       \n\
       `nameSpaces` item (tag-24 payload, the `IssuerSignedItem`):\n\
       \n\
       ```cbor\n\
       {}\n\
       ```\n\
       \n\
       `issuerAuth` payload (tag-24 payload, the `MobileSecurityObject`):\n\
       \n\
       ```cbor\n\
       {}\n\
       ```\n\
       \n\
       `Sig_structure`, the bytes the issuer signature signs:\n\
       \n\
       ```cbor\n\
       {}\n\
       ```\n\
       \n\
       ## Document hex (`minimal-mdoc.cbor`, {} bytes)\n\
       \n\
       ```\n\
       {}\n\
       ```\n",
      hex(&random),
      hex(&did.0),
      hex(&credential_key.x),
      hex(&credential_key.y),
      std::str::from_utf8(&credential.validity.signed).unwrap(),
      std::str::from_utf8(&credential.validity.valid_from).unwrap(),
      std::str::from_utf8(&credential.validity.valid_until).unwrap(),
      hex(issuer_point.x().unwrap()),
      hex(issuer_point.y().unwrap()),
      hex(&signature_bytes),
      diag(&document_bytes),
      diag(&item_bytes.inner_bytes),
      diag(&mso_bytes),
      diag(&signed_payload),
      document_bytes.len(),
      hex(&document_bytes),
    ),
  )
  .unwrap();
  println!(
    "wrote {} ({} bytes) and minimal-mdoc.md",
    cred_dir.join("minimal-mdoc.cbor").display(),
    document_bytes.len()
  );
}
