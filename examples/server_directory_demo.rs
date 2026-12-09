//! CATD key-transparency epochs, end to end, through the public API.
//!
//! ```sh
//! cargo run --release --example server_directory_demo
//! cargo run --release --example server_directory_demo -- --credential mdoc
//! ```

use std::{
  error::Error,
  io::{self, Write as _},
  sync::Arc,
};

use auth_dict_via_folding::{
  credential::{
    mdoc::MinimalMdocCredential, poseidon_ecdsa::PoseidonEcdsaCredential, CredentialClaims,
    CredentialScheme,
  },
  head::VerifiedHead,
  holder,
  lookup::verify_lookup,
  nova::{SystemConfig, SystemParameters},
  operator::Operator,
  types::{AuthDictError, CredentialSalt, Did, E2eeKey, P256PublicKey},
};
use p256::ecdsa::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};

const DEPTH: usize = 32;

#[derive(Clone, Copy)]
enum CredentialMode {
  Simplified,
  Mdoc,
}

impl CredentialMode {
  fn parse(value: &str) -> Result<Self, io::Error> {
    match value {
      "simplified" => Ok(Self::Simplified),
      "mdoc" => Ok(Self::Mdoc),
      _ => Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "credential must be `simplified` or `mdoc`",
      )),
    }
  }

  fn label(self) -> &'static str {
    match self {
      Self::Simplified => "simplified credential (default)",
      Self::Mdoc => "minimal mdoc credential",
    }
  }
}

struct DemoConfig {
  credential: CredentialMode,
  writes_per_epoch: usize,
  updates_per_epoch: usize,
  epochs: usize,
  lookups_per_epoch: usize,
}

impl DemoConfig {
  fn parse() -> Result<Self, Box<dyn Error>> {
    let mut config = Self {
      credential: CredentialMode::Simplified,
      writes_per_epoch: 100,
      updates_per_epoch: 20,
      epochs: 4,
      lookups_per_epoch: 10_000,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
      match argument.as_str() {
        "--credential" => {
          let value = arguments.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "--credential requires a value")
          })?;
          config.credential = CredentialMode::parse(&value)?;
        }
        _ => {
          return Err(
            io::Error::new(
              io::ErrorKind::InvalidInput,
              format!("unknown argument `{argument}`"),
            )
            .into(),
          );
        }
      }
    }
    Ok(config)
  }

  fn additions_per_epoch(&self) -> usize {
    self.writes_per_epoch - self.updates_per_epoch
  }
}

trait DemoCredential: CredentialScheme<Credential = Self> {
  fn issue(
    issuer: &SigningKey,
    did: Did,
    credential_key: P256PublicKey,
    index: usize,
  ) -> Result<Self, AuthDictError>;
}

impl DemoCredential for PoseidonEcdsaCredential {
  fn issue(
    issuer: &SigningKey,
    did: Did,
    credential_key: P256PublicKey,
    _index: usize,
  ) -> Result<Self, AuthDictError> {
    Ok(Self::issue(issuer, did, credential_key))
  }
}

impl DemoCredential for MinimalMdocCredential {
  fn issue(
    issuer: &SigningKey,
    did: Did,
    credential_key: P256PublicKey,
    index: usize,
  ) -> Result<Self, AuthDictError> {
    let mut random = [0x4d; 16];
    random[..8].copy_from_slice(&(index as u64).to_be_bytes());
    Self::issue(issuer, did, credential_key, random)
  }
}

struct Entry {
  credential_salt: CredentialSalt,
  holder: SigningKey,
  claims: CredentialClaims,
  version: u64,
}

fn progress(label: &str, completed: usize, total: usize) -> io::Result<()> {
  print!("\r{label} [{completed}/{total}]");
  io::stdout().flush()
}

fn public_key(key: &VerifyingKey) -> P256PublicKey {
  key.into()
}

fn did(index: usize) -> Did {
  let mut bytes = [0x44; 32];
  bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
  Did(bytes)
}

fn e2ee_key(index: usize, version: u64) -> E2eeKey {
  let mut bytes = [0x4b; 32];
  bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
  bytes[8..16].copy_from_slice(&version.to_be_bytes());
  E2eeKey(bytes)
}

fn new_entry(index: usize) -> Entry {
  let holder = SigningKey::random(&mut OsRng);
  let mut credential_salt = [0; 16];
  OsRng.fill_bytes(&mut credential_salt);
  Entry {
    credential_salt,
    claims: CredentialClaims {
      did: did(index),
      credential_key: public_key(holder.verifying_key()),
    },
    holder,
    version: 0,
  }
}

fn write<C: DemoCredential>(
  operator: &mut Operator<C>,
  parameters: &SystemParameters<C>,
  issuer: &SigningKey,
  entry: &mut Entry,
  index: usize,
  publish: bool,
) -> Result<(), Box<dyn Error>> {
  let credential = if entry.version == 0 {
    Some(C::issue(
      issuer,
      entry.claims.did,
      entry.claims.credential_key,
      index,
    )?)
  } else {
    None
  };
  let version = entry.version + 1;
  let (request, _) = holder::authorize::<C>(
    &entry.holder,
    parameters.delta(),
    entry.claims,
    credential,
    entry.credential_salt,
    e2ee_key(index, version),
    version,
  )?;
  operator.write(request, publish)?;
  entry.version = version;
  Ok(())
}

fn publish<C: DemoCredential>(
  operator: &Operator<C>,
  parameters: &SystemParameters<C>,
  previous: &VerifiedHead,
) -> Result<VerifiedHead, Box<dyn Error>> {
  let head = operator.publish_checkpoint()?;
  Ok(head.verify_extension(parameters, previous)?)
}

fn serve_lookups<C: DemoCredential>(
  operator: &Operator<C>,
  head: &VerifiedHead,
  entry_count: usize,
  lookup_count: usize,
) -> Result<(), Box<dyn Error>> {
  progress("Serving lookups", 0, lookup_count)?;
  for index in 0..lookup_count {
    let identifier = if index % 10 == 9 {
      did(entry_count + index + 1)
    } else {
      did(index % entry_count)
    };
    let proof = operator.lookup_proof(identifier)?;
    verify_lookup(head.root, head.tree_depth, identifier, &proof)?;
    progress("Serving lookups", index + 1, lookup_count)?;
  }
  println!("\n");
  Ok(())
}

fn run<C: DemoCredential>(config: &DemoConfig) -> Result<(), Box<dyn Error>> {
  let issuer = SigningKey::random(&mut OsRng);
  let mut nonce = [0u8; 32];
  OsRng.fill_bytes(&mut nonce);
  let parameters = Arc::new(SystemParameters::<C>::setup(
    SystemConfig {
      tree_depth: DEPTH,
      nonce,
    },
    public_key(issuer.verifying_key()),
  )?);
  let mut operator = Operator::new(parameters.clone())?;
  let mut accepted = VerifiedHead::genesis(&parameters)?;
  let additions_per_epoch = config.additions_per_epoch();
  let final_entry_count = config.writes_per_epoch + (config.epochs - 1) * additions_per_epoch;
  let mut entries = Vec::with_capacity(final_entry_count);

  println!(
    "Setting up a directory for up to {} identifiers.\n",
    (1u128 << DEPTH) - 1
  );
  println!("Epoch 1 (bootstrap)");
  println!("-------------------");
  progress("Adding new entries", 0, config.writes_per_epoch)?;
  for index in 0..config.writes_per_epoch {
    let mut entry = new_entry(index);
    write(
      &mut operator,
      &parameters,
      &issuer,
      &mut entry,
      index,
      index + 1 == config.writes_per_epoch,
    )?;
    entries.push(entry);
    progress("Adding new entries", index + 1, config.writes_per_epoch)?;
  }
  println!();
  println!("Compressing and publishing the epoch head...");
  accepted = publish(&operator, &parameters, &accepted)?;
  println!(
    "Published: {} writes, {} entries.",
    accepted.steps, accepted.entry_count
  );
  serve_lookups(
    &operator,
    &accepted,
    entries.len(),
    config.lookups_per_epoch,
  )?;

  for epoch in 2..=config.epochs {
    println!("Epoch {epoch}");
    println!("--------");
    println!(
      "{} updates, {additions_per_epoch} new entries",
      config.updates_per_epoch
    );
    progress("Applying writes", 0, config.writes_per_epoch)?;

    for (index, entry) in entries
      .iter_mut()
      .take(config.updates_per_epoch)
      .enumerate()
    {
      write(&mut operator, &parameters, &issuer, entry, index, false)?;
      progress("Applying writes", index + 1, config.writes_per_epoch)?;
    }

    for offset in 0..additions_per_epoch {
      let index = entries.len();
      let mut entry = new_entry(index);
      write(
        &mut operator,
        &parameters,
        &issuer,
        &mut entry,
        index,
        offset + 1 == additions_per_epoch,
      )?;
      entries.push(entry);
      progress(
        "Applying writes",
        config.updates_per_epoch + offset + 1,
        config.writes_per_epoch,
      )?;
    }
    println!();
    println!("Compressing and publishing the epoch head...");
    accepted = publish(&operator, &parameters, &accepted)?;
    println!(
      "Published: {} writes, {} entries.",
      accepted.steps, accepted.entry_count
    );
    serve_lookups(
      &operator,
      &accepted,
      entries.len(),
      config.lookups_per_epoch,
    )?;
  }

  println!(
    "Demo complete: {} compressed heads cover {} writes and {final_entry_count} identifiers.",
    config.epochs,
    config.epochs * config.writes_per_epoch
  );
  Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
  let config = DemoConfig::parse()?;
  println!("CATD key-transparency server demo");
  println!("=================================");
  println!("This demo shows the server's work sequentially for clarity.");
  println!("Compression and lookup serving can be parallelized in a deployment.\n");
  println!("Mode");
  println!("----");
  println!("Credential: {}", config.credential.label());
  println!("Writes per epoch: {}", config.writes_per_epoch);
  println!("Epochs: {}", config.epochs);
  println!("Lookups per epoch: {}\n", config.lookups_per_epoch);

  match config.credential {
    CredentialMode::Simplified => run::<PoseidonEcdsaCredential>(&config),
    CredentialMode::Mdoc => run::<MinimalMdocCredential>(&config),
  }
}
