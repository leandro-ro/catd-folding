//! Shared fixtures and measurement schedule for the CATD benchmarks.
#![allow(dead_code)]

use std::{
  sync::Arc,
  time::{Duration, Instant},
};

#[allow(unused_imports)]
#[path = "support/profile.rs"]
pub mod profile;
use bincode::{config, serde::encode_to_vec};
use criterion::{black_box, measurement::WallTime, BenchmarkGroup, Criterion, SamplingMode};
use flate2::{write::ZlibEncoder, Compression};
use nova_snark::{
  frontend::{
    num::AllocatedNum, shape_cs::ShapeCS, AllocatedBit, Boolean, ConstraintSystem, SynthesisError,
  },
  nova::PublicParams,
  traits::{circuit::StepCircuit, snark::default_ck_hint},
};
use profile::suite::{
  circuit::state::STATE_ARITY,
  credential::{CredentialClaims, CredentialScheme},
  encoding::public_key_to_fields,
  hash::{credential_key_commitment, prehash, write_digest},
  head::Head,
  lookup::{verify_lookup, LookupProof, LookupResult},
  nova::{JerryEngine, ProverExecution, SystemConfig, SystemParameters, TomEngine},
  operator::{Operator, WriteRequest},
  types::{Did, E2eeKey, PublicKey, SignatureBytes},
};
use profile::{
  nist::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey},
  Fp,
};

/// Dictionary depth, so capacity is `2^DEPTH - 1` identifiers.
pub const DEFAULT_DEPTH: usize = 32;
/// Identifiers written before any measurement, which fixes the transactional-copy cost.
pub const PREFILL: usize = 256;
/// Samples for the sub-second benchmarks: folds, head verification, lookups.
pub const SAMPLES: usize = 100;
/// Samples for checkpoint generation.
pub const CHECKPOINT_SAMPLES: usize = 10;
/// Samples for deployment setup.
pub const DEPLOYMENT_SAMPLES: usize = 10;

pub fn env_usize(name: &str, default: usize, minimum: usize, maximum: usize) -> usize {
  let Some(raw) = std::env::var(name).ok() else {
    return default;
  };
  let value = raw
    .parse::<usize>()
    .unwrap_or_else(|_| panic!("{name}: {raw:?} is not an integer"));
  assert!(
    (minimum..=maximum).contains(&value),
    "{name}: {value} is outside {minimum}..={maximum}"
  );
  value
}

pub fn sign(key: &SigningKey, digest: [u8; Fp::SIZE]) -> SignatureBytes {
  let signature: Signature = key.sign_prehash(&digest).expect("sign the write prehash");
  signature.into()
}

pub fn written_did(index: usize) -> Did {
  let mut did = [0u8; 32];
  did[..8].copy_from_slice(&(index as u64).to_be_bytes());
  did[8] = 0xa5;
  Did(did)
}

pub fn value(index: usize) -> E2eeKey {
  let mut key = [0u8; 32];
  key[..8].copy_from_slice(&(index as u64).to_be_bytes());
  key[8] = 0x5a;
  E2eeKey(key)
}

/// A running deployment plus the timings needed to size every benchmark group's budget.
pub struct Fixture<C: CredentialScheme> {
  pub parameters: Arc<SystemParameters<C>>,
  pub operator: Operator<C>,
  pub issuer: SigningKey,
  pub issuer_key: PublicKey,
  pub nonce: [u8; 32],
  pub holders: Vec<SigningKey>,
  next: usize,
  issue: fn(&SigningKey, CredentialClaims) -> C::Credential,
  /// How long this deployment's own setup took, used to budget the `setup` group.
  pub setup: Duration,
  /// One write at the prefilled size.
  pub write: Duration,
}

impl<C: CredentialScheme> Fixture<C> {
  pub fn new(
    depth: usize,
    prefill: usize,
    issue: fn(&SigningKey, CredentialClaims) -> C::Credential,
    execution: ProverExecution,
  ) -> Self {
    let issuer = SigningKey::from_slice(&[1; Fp::SIZE]).expect("fixture issuer key");
    let issuer_key = issuer.verifying_key().into();
    let nonce = [0x42; 32];

    let start = Instant::now();
    let parameters = Arc::new(
      SystemParameters::<C>::setup(
        SystemConfig {
          tree_depth: depth,
          nonce,
        },
        issuer_key,
      )
      .expect("deployment setup"),
    );
    let setup = start.elapsed();

    let mut fixture = Self {
      operator: Operator::new(parameters.clone()).expect("operator"),
      parameters,
      issuer,
      issuer_key,
      nonce,
      holders: Vec::new(),
      next: 0,
      issue,
      setup,
      write: Duration::ZERO,
    };
    fixture.operator.set_prover_execution(execution);
    for _ in 0..prefill {
      let request = fixture.generate_write_request();
      let start = Instant::now();
      fixture
        .operator
        .write(request, true)
        .expect("prefill write");
      fixture.write = start.elapsed();
    }
    fixture
  }

  pub fn claims(&self, index: usize) -> CredentialClaims {
    CredentialClaims {
      did: written_did(index),
      credential_key: self.holders[index].verifying_key().into(),
    }
  }

  /// Issues a credential for a fresh identifier and signs its write.
  pub fn generate_write_request(&mut self) -> WriteRequest<C> {
    let index = self.next;
    self.next += 1;
    let mut scalar = [0u8; Fp::SIZE];
    scalar[Fp::SIZE - 8..].copy_from_slice(&(index as u64 + 2).to_be_bytes());
    self
      .holders
      .push(SigningKey::from_slice(&scalar).expect("fixture holder key"));
    let claims = self.claims(index);
    let credential = (self.issue)(&self.issuer, claims);
    let credential_salt = (index as u128).to_be_bytes();
    let new_key = value(index);
    let digest = self
      .operator
      .write_prehash(claims, credential_salt, new_key)
      .expect("write prehash");
    WriteRequest {
      claims,
      credential: Some(credential),
      credential_salt,
      new_key,
      holder_signature: sign(&self.holders[index], digest),
    }
  }

  /// Signs the next write to an identifier that already has an entry.
  pub fn prepare_later_write(&self, index: usize) -> WriteRequest<C> {
    let claims = self.claims(index);
    let credential_salt = (index as u128).to_be_bytes();
    let new_key = value(self.next + index);
    let digest = self
      .operator
      .write_prehash(claims, credential_salt, new_key)
      .expect("write prehash");
    WriteRequest {
      claims,
      credential: None,
      credential_salt,
      new_key,
      holder_signature: sign(&self.holders[index], digest),
    }
  }
}

/// A step that does nothing, so its augmented parameters isolate Nova's own recursion overhead.
#[derive(Clone)]
pub struct PassthroughCircuit;

impl StepCircuit<Fp> for PassthroughCircuit {
  fn arity(&self) -> usize {
    STATE_ARITY
  }

  fn synthesize<CS: ConstraintSystem<Fp>>(
    &self,
    _cs: &mut CS,
    z: &[AllocatedNum<Fp>],
  ) -> Result<Vec<AllocatedNum<Fp>>, SynthesisError> {
    Ok(z.to_vec())
  }
}

/// The square side Spartan pads the primary R1CS to, which is the size of the inner product
/// argument that dominates compression. Cost therefore steps by 2x at each boundary rather than
/// growing smoothly with depth.
pub fn padded_side(constraints: usize, variables: usize) -> usize {
  constraints.max(variables).next_power_of_two()
}

/// Serialized and zlib-compressed byte counts for one artifact.
pub fn artifact_size<T: serde::Serialize>(value: &T) -> (usize, usize) {
  let raw = encode_to_vec(value, config::legacy()).expect("serialize artifact");
  let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
  std::io::Write::write_all(&mut encoder, &raw).expect("compress artifact");
  let compressed = encoder.finish().expect("finish compression");
  (raw.len(), compressed.len())
}

fn credential_shape<C: CredentialScheme>(
  credential: &C::Credential,
  issuer: PublicKey,
) -> (usize, usize, usize) {
  let mut cs = ShapeCS::<TomEngine>::new();
  let (x, y) = public_key_to_fields(issuer).expect("issuer coordinates");
  let x = AllocatedNum::alloc(cs.namespace(|| "issuer x"), || Ok(x)).expect("allocate x");
  let y = AllocatedNum::alloc(cs.namespace(|| "issuer y"), || Ok(y)).expect("allocate y");
  let endorsed = Boolean::from(
    AllocatedBit::alloc(cs.namespace(|| "endorsed"), Some(true)).expect("allocate case bit"),
  );
  let constraints = cs.num_constraints();
  let variables = cs.num_aux();
  C::synthesize(cs.namespace(|| "credential"), credential, &x, &y, &endorsed)
    .expect("credential shape");
  (
    cs.num_constraints() - constraints,
    cs.num_aux() - variables,
    cs.num_inputs(),
  )
}

fn report_preamble<C: CredentialScheme>(
  fixture: &Fixture<C>,
  depth: usize,
  prefill: usize,
  title: &str,
  credential: &C::Credential,
  head: &Head<C>,
  proof: &LookupProof,
) {
  let baseline = PublicParams::<TomEngine, JerryEngine, PassthroughCircuit>::setup(
    &PassthroughCircuit,
    &*default_ck_hint(),
    &*default_ck_hint(),
  )
  .expect("baseline public parameters");
  let (augmentation, secondary) = baseline.num_constraints();
  let (augmented, _) = fixture.parameters.public_params().num_constraints();
  let variables = fixture.parameters.public_params().num_variables().0;
  let padded = padded_side(augmented, variables);

  println!();
  println!(
    "{title}: depth {depth}, capacity {} identifiers, prefilled to {prefill}",
    (1u128 << depth) - 1
  );
  println!();
  println!("constraints");
  let credential = credential_shape::<C>(credential, fixture.issuer_key);
  println!(
    "  credential: constraints={}, auxiliary variables={}, inputs={}",
    credential.0, credential.1, credential.2
  );
  println!(
    "  {:<24} {:>12} {:>12} {:>12} {:>12}",
    "", "step", "augmented", "secondary", "ipa domain"
  );
  println!(
    "  {:<24} {:>12} {augmented:>12} {secondary:>12} {padded:>12}",
    "write",
    augmented - augmentation
  );
  println!(
    "  {:<24} {augmentation:>12} {augmentation:>12} {secondary:>12} {:>12}",
    "nova augmentation", ""
  );
  println!(
    "  room under the 2^{} domain: {}, over the 2^{} domain by: {}",
    padded.trailing_zeros(),
    padded as i64 - augmented.max(variables) as i64,
    (padded / 2).trailing_zeros(),
    augmented.max(variables) as i64 - (padded / 2) as i64,
  );

  let (head_raw, head_zlib) = artifact_size(&head.proof);
  let (lookup_raw, lookup_zlib) = artifact_size(proof);
  println!();
  println!("artifact sizes                        raw         zlib");
  println!("  {:<24} {head_raw:>12} {head_zlib:>12}", "head proof");
  println!(
    "  {:<24} {lookup_raw:>12} {lookup_zlib:>12}",
    "lookup proof (present)"
  );
  println!();
}

/// Sizes a group's sample count and budget from one observed iteration; the extra quarter keeps
/// criterion deterministically at two iterations per sample without warning.
pub fn budget(group: &mut BenchmarkGroup<'_, WallTime>, samples: usize, observed: Duration) {
  group
    .sample_size(samples)
    .sampling_mode(SamplingMode::Flat)
    .measurement_time(observed * samples as u32 * 5 / 4 + Duration::from_secs(1));
}

/// The full per-operation measurement schedule: server folds, holder request prep, checkpoint
/// publication and verification, client lookup, and deployment setup.
pub fn run<C: CredentialScheme>(
  c: &mut Criterion,
  scheme: &str,
  title: &str,
  issue: fn(&SigningKey, CredentialClaims) -> C::Credential,
) {
  let depth = env_usize("CATD_DEPTH", DEFAULT_DEPTH, 16, 63);
  let prefill = PREFILL;
  let samples = env_usize("CATD_SAMPLES", SAMPLES, 10, 10_000);
  let checkpoint_samples = env_usize("CATD_CHECKPOINT_SAMPLES", CHECKPOINT_SAMPLES, 10, 10_000);
  let deployment_samples = env_usize("CATD_DEPLOYMENT_SAMPLES", DEPLOYMENT_SAMPLES, 10, 10_000);

  let execution = prover_execution();
  let root = if cfg!(feature = "bench-384") {
    "auth-dict-384"
  } else {
    "auth-dict"
  };
  println!("Tom/Jerry-{} ({scheme})", Fp::NUM_LIMBS * 64);
  let benchmark_root = if let Some(device) = execution.gpu_device() {
    let threads = execution.threads().unwrap();
    println!("Prover execution: CUDA device {device}, {threads} CPU workers; setup, holder and client operations remain on CPU");
    format!("{root}/{scheme}/gpu")
  } else {
    println!("Prover execution: CPU (Rayon default pool)");
    format!("{root}/{scheme}")
  };
  let mut fixture = Fixture::<C>::new(depth, prefill, issue, execution);

  // Later writes are slightly faster because they skip native issuer-signature verification and one Merkle update, so this write upper-bounds general writes.
  let observed = fixture.write;
  let mut group = c.benchmark_group(format!("{benchmark_root}/server/d{depth}-n{prefill}"));
  budget(&mut group, samples, observed);
  group.bench_function("write", |b| {
    b.iter_custom(|iterations| {
      let mut total = Duration::ZERO;
      for _ in 0..iterations {
        let request = fixture.generate_write_request();
        let start = Instant::now();
        fixture.operator.write(request, true).expect("write");
        total += start.elapsed();
      }
      total
    })
  });
  group.finish();

  let start = Instant::now();
  let mut head = fixture
    .operator
    .publish_checkpoint()
    .expect("publish checkpoint");
  let publication = start.elapsed();
  let looked_up = written_did(0);
  let proof = fixture
    .operator
    .lookup_proof(looked_up)
    .expect("lookup proof");
  let credential = issue(&fixture.issuer, fixture.claims(0));
  assert_eq!(
    C::verify(&credential, fixture.issuer_key).expect("credential verifies"),
    fixture.claims(0)
  );
  report_preamble(&fixture, depth, prefill, title, &credential, &head, &proof);

  // Holder-side request preparation: one Poseidon hash and one signature. It never proves
  // anything, and it never reads the directory.
  //
  // The holder caches the salted key commitment from enrollment and learns the version from
  // its last lookup, so what it pays per request is the digest and the signature alone.
  let claims = fixture.claims(0);
  let holder_key = fixture.holders[0].clone();
  let new_key = value(usize::MAX / 2);
  let delta = fixture.parameters.delta();
  let (x, y) = public_key_to_fields(claims.credential_key).expect("holder key");
  let credential_salt = 0u128.to_be_bytes();
  let commitment = credential_key_commitment(x, y, credential_salt);
  let version = match verify_lookup(fixture.operator.state().root, depth, claims.did, &proof)
    .expect("verify opening")
  {
    LookupResult::Present { version, .. } => version + 1,
    LookupResult::Absent => unreachable!("identity zero was written during the prefill"),
  };
  assert_eq!(
    prehash(write_digest(
      delta, claims.did, commitment, new_key, version
    )),
    fixture
      .operator
      .write_prehash(claims, credential_salt, new_key)
      .expect("write prehash"),
    "the holder must reconstruct exactly the digest the operator will check"
  );

  let mut group = c.benchmark_group(format!("{benchmark_root}/holder/d{depth}"));
  group.bench_function("write_request", |b| {
    b.iter(|| {
      let digest = write_digest(
        black_box(delta),
        black_box(claims.did),
        black_box(commitment),
        black_box(new_key),
        black_box(version),
      );
      black_box(sign(&holder_key, prehash(digest)))
    })
  });
  group.finish();

  // End of epoch: what the operator pays to publish, and what every client pays once to trust it.
  let mut group = c.benchmark_group(format!("{benchmark_root}/server/d{depth}"));
  budget(&mut group, checkpoint_samples, publication);
  group.warm_up_time(Duration::from_millis(1));
  group.bench_function("publish_checkpoint", |b| {
    b.iter(|| {
      head = black_box(&fixture.operator)
        .publish_checkpoint()
        .expect("publish checkpoint");
    })
  });
  group.finish();

  let start = Instant::now();
  let verified = head.verify(&fixture.parameters).expect("verify head");
  let verification = start.elapsed();
  assert_eq!(verified.root, fixture.operator.state().root);
  assert_eq!(verified.steps, fixture.next);
  println!("CPU verified checkpoint covering {} writes", verified.steps);

  let mut group = c.benchmark_group(format!("{benchmark_root}/client/d{depth}"));
  budget(&mut group, samples, verification);
  group.bench_function("verify_head", |b| {
    b.iter(|| {
      black_box(&head)
        .verify(black_box(&fixture.parameters))
        .expect("verify head")
    })
  });
  group.finish();

  // Per lookup, on the client: check one opening against the commitment the verified head fixed.
  let mut group = c.benchmark_group(format!("{benchmark_root}/client/d{depth}"));
  group.bench_function("lookup_verify", |b| {
    b.iter(|| {
      verify_lookup(
        black_box(verified.root),
        black_box(verified.tree_depth),
        black_box(looked_up),
        black_box(&proof),
      )
      .expect("verify lookup")
    })
  });
  group.finish();

  // One-time deployment cost: Nova public parameters and the compression key pair.
  let issuer_key = fixture.issuer_key;
  let nonce = fixture.nonce;
  let mut group = c.benchmark_group(format!("{benchmark_root}/server/d{depth}"));
  budget(&mut group, deployment_samples, fixture.setup);
  group.warm_up_time(Duration::from_millis(1));
  group.bench_function("deployment", |b| {
    b.iter(|| {
      SystemParameters::<C>::setup(
        black_box(SystemConfig {
          tree_depth: depth,
          nonce,
        }),
        black_box(issuer_key),
      )
      .expect("deployment setup")
    })
  });
  group.finish();
}

/// Benchmarks select CUDA with the same Cargo feature as the backend.
pub fn prover_execution() -> ProverExecution {
  #[cfg(feature = "gpu")]
  {
    let workers = match env_usize("RAYON_NUM_THREADS", 0, 0, usize::MAX) {
      0 => std::thread::available_parallelism().map_or(1, usize::from),
      workers => workers,
    };
    ProverExecution::cuda(workers, 0).expect("initialize CUDA execution")
  }
  #[cfg(not(feature = "gpu"))]
  {
    ProverExecution::normal()
  }
}
