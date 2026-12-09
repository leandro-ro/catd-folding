//! Benchmarks a warm Nova fold for native and emulated NIST ECDSA and a counter-only baseline.

mod shared;

use std::{
  marker::PhantomData,
  sync::Arc,
  time::{Duration, Instant},
};

use auth_dict_via_folding::gadgets::ecdsa_nonnative::{
  ecdsa_verify_nonnative, EcdsaInstance, NistDomain,
};
use criterion::{criterion_group, criterion_main, Criterion, SamplingMode};
use ff::{Field, PrimeField, PrimeFieldBits};
use nova_snark::{
  frontend::{
    num::AllocatedNum, shape_cs::ShapeCS, AllocatedBit, ConstraintSystem, SynthesisError,
  },
  nova::{PublicParams, RecursiveSNARK},
  provider::{PallasEngine, VestaEngine},
  traits::{circuit::StepCircuit, snark::default_ck_hint, Engine},
};
use num_bigint::{BigInt, Sign};
use shared::profile::{
  nist::{
    elliptic_curve::{ops::Reduce, sec1::ToEncodedPoint, Curve},
    ProjectivePoint, Scalar,
  },
  suite::{
    encoding::public_key_to_fields,
    nova::{JerryEngine, TomEngine},
    types::PublicKey,
  },
  verify_inverse, Fp, Nist, PALLAS_VESTA, TOM_JERRY,
};

#[derive(Clone)]
struct SignatureInstance {
  q: (Fp, Fp),
  r: Scalar,
  s_inv: Scalar,
  z: Scalar,
  integers: EcdsaInstance,
}

fn instance(index: u64) -> SignatureInstance {
  let (d, z, k) = (
    Scalar::from(3u64),
    Scalar::from(index + 101),
    Scalar::from(index + 11),
  );
  let q = (ProjectivePoint::GENERATOR * d)
    .to_affine()
    .to_encoded_point(false);
  let nonce = (ProjectivePoint::GENERATOR * k)
    .to_affine()
    .to_encoded_point(false);
  let r = <Scalar as Reduce<<Nist as Curve>::Uint>>::reduce_bytes(nonce.x().unwrap());
  let s = k.invert().expect("nonzero nonce") * (z + r * d);
  let s_inv = s.invert().expect("nonzero signature scalar");
  let (x, y) = (q.x().unwrap(), q.y().unwrap());
  SignatureInstance {
    q: public_key_to_fields(PublicKey {
      x: (*x).into(),
      y: (*y).into(),
    })
    .expect("canonical NIST coordinates"),
    r,
    s_inv,
    z,
    integers: EcdsaInstance {
      q_x: BigInt::from_bytes_be(Sign::Plus, x),
      q_y: BigInt::from_bytes_be(Sign::Plus, y),
      r: BigInt::from_bytes_be(Sign::Plus, &r.to_repr()),
      s_inv: BigInt::from_bytes_be(Sign::Plus, &s_inv.to_repr()),
      z: BigInt::from_bytes_be(Sign::Plus, &z.to_repr()),
    },
  }
}

fn alloc_scalar_bits<CS: ConstraintSystem<Fp>>(
  mut cs: CS,
  value: &Scalar,
) -> Result<Vec<AllocatedBit>, SynthesisError> {
  let bytes = value.to_repr();
  (0..Fp::SIZE * 8)
    .map(|i| {
      let bit = bytes[Fp::SIZE - 1 - i / 8] >> (i % 8) & 1 != 0;
      AllocatedBit::alloc(cs.namespace(|| format!("bit {i}")), Some(bit))
    })
    .collect()
}

fn increment<F: PrimeField, CS: ConstraintSystem<F>>(
  mut cs: CS,
  z: &[AllocatedNum<F>],
) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
  let next = AllocatedNum::alloc(cs.namespace(|| "next"), || {
    Ok(z[0].get_value().unwrap_or(F::ZERO) + F::ONE)
  })?;
  cs.enforce(
    || "next = z + 1",
    |lc| lc + z[0].get_variable() + CS::one(),
    |lc| lc + CS::one(),
    |lc| lc + next.get_variable(),
  );
  Ok(vec![next])
}

#[derive(Clone)]
struct CounterStep;

impl<F: PrimeField> StepCircuit<F> for CounterStep {
  fn arity(&self) -> usize {
    1
  }

  fn synthesize<CS: ConstraintSystem<F>>(
    &self,
    cs: &mut CS,
    z: &[AllocatedNum<F>],
  ) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
    increment(cs.namespace(|| "counter"), z)
  }
}

#[derive(Clone)]
struct NativeStep(SignatureInstance);

impl StepCircuit<Fp> for NativeStep {
  fn arity(&self) -> usize {
    1
  }

  fn synthesize<CS: ConstraintSystem<Fp>>(
    &self,
    cs: &mut CS,
    z: &[AllocatedNum<Fp>],
  ) -> Result<Vec<AllocatedNum<Fp>>, SynthesisError> {
    let q_x = AllocatedNum::alloc(cs.namespace(|| "q x"), || Ok(self.0.q.0))?;
    let q_y = AllocatedNum::alloc(cs.namespace(|| "q y"), || Ok(self.0.q.1))?;
    let r = alloc_scalar_bits(cs.namespace(|| "r"), &self.0.r)?;
    let s_inv = alloc_scalar_bits(cs.namespace(|| "s inverse"), &self.0.s_inv)?;
    let digest = alloc_scalar_bits(cs.namespace(|| "digest"), &self.0.z)?;
    verify_inverse::<JerryEngine, _>(cs.namespace(|| "ecdsa"), &q_x, &q_y, &r, &s_inv, &digest)?;
    increment(cs.namespace(|| "counter"), z)
  }
}

#[derive(Clone)]
struct EmulatedStep<F: PrimeField> {
  domain: Arc<NistDomain>,
  instance: EcdsaInstance,
  marker: PhantomData<F>,
}

impl<F: PrimeField + PrimeFieldBits> StepCircuit<F> for EmulatedStep<F> {
  fn arity(&self) -> usize {
    1
  }

  fn synthesize<CS: ConstraintSystem<F>>(
    &self,
    cs: &mut CS,
    z: &[AllocatedNum<F>],
  ) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
    ecdsa_verify_nonnative(cs.namespace(|| "ecdsa"), &self.domain, Some(&self.instance))?;
    increment(cs.namespace(|| "counter"), z)
  }
}

fn samples() -> usize {
  shared::env_usize("ECDSA_CYCLES_SAMPLES", 100, 10, 10_000)
}

fn wanted(cycle: &str) -> bool {
  std::env::var("CURVE")
    .ok()
    .is_none_or(|filter| cycle.to_lowercase().contains(&filter.to_lowercase()))
}

fn register<E1, E2, C>(
  c: &mut Criterion,
  cycle: &str,
  variant: &str,
  workload: &str,
  make: impl Fn(u64) -> C,
) where
  E1: Engine<Base = <E2 as Engine>::Scalar>,
  E2: Engine<Base = <E1 as Engine>::Scalar>,
  C: StepCircuit<E1::Scalar>,
{
  let execution = shared::prover_execution();
  let template = make(0);
  let mut shape = ShapeCS::<E1>::new();
  let z =
    AllocatedNum::alloc(shape.namespace(|| "z"), || Ok(E1::Scalar::ZERO)).expect("allocate state");
  template
    .synthesize(&mut shape, &[z])
    .expect("synthesize shape");
  let step_constraints = shape.num_constraints();
  drop(shape); // Release the emulated circuit's matrices before Nova builds the augmented shape.
  let pp = PublicParams::<E1, E2, C>::setup(&template, &*default_ck_hint(), &*default_ck_hint())
    .expect("public parameters");
  let (primary, secondary) = pp.num_constraints();
  println!(
    "ecdsa-cycles/{cycle}/{variant}/{workload}: step constraints={step_constraints}, augmented constraints={primary}/{secondary} (primary/secondary)"
  );

  let z0 = [E1::Scalar::ZERO];
  let mut seed =
    RecursiveSNARK::<E1, E2, C>::new(&pp, &template, &z0).expect("initialize recursive proof");

  execution
    .run(|| seed.prove_step(&pp, &template))
    .expect("initialize one-step proof");

  let fold = |input_id| {
    let circuit = make(input_id);
    let mut proof = seed.clone();
    let start = Instant::now();
    execution
      .run(|| proof.prove_step(&pp, &circuit))
      .expect("fold");
    let elapsed = start.elapsed();
    let output = proof.verify(&pp, 2, &z0).expect("verify fold");
    assert_eq!(output, [E1::Scalar::from(2)]);
    elapsed
  };

  let observed = fold(1);
  let root = if execution.gpu_device().is_some() {
    "ecdsa-cycles/gpu"
  } else {
    "ecdsa-cycles"
  };
  let mut group = c.benchmark_group(format!("{root}/{cycle}/{variant}/fold"));
  group
    .sample_size(samples())
    .sampling_mode(SamplingMode::Flat)
    .warm_up_time(Duration::from_millis(1))
    .measurement_time(observed * samples() as u32 * 5 / 4 + Duration::from_secs(1));
  group.bench_function(workload, |b| {
    let mut index = 2u64;
    b.iter_custom(|iterations| {
      let mut total = Duration::ZERO;
      for _ in 0..iterations {
        total += fold(index);
        index += 1;
      }
      total
    });
  });
  group.finish();
}

fn register_cycle<E1, E2>(c: &mut Criterion, cycle: &str, domain: &Arc<NistDomain>)
where
  E1: Engine<Base = <E2 as Engine>::Scalar>,
  E2: Engine<Base = <E1 as Engine>::Scalar>,
  E1::Scalar: PrimeFieldBits,
{
  register::<E1, E2, EmulatedStep<E1::Scalar>>(c, cycle, "emulated", "ecdsa", |index| {
    EmulatedStep {
      domain: domain.clone(),
      instance: instance(index).integers,
      marker: PhantomData,
    }
  });
}

fn bench_ecdsa_cycles(c: &mut Criterion) {
  if wanted(&format!("{TOM_JERRY}-baseline")) {
    register::<TomEngine, JerryEngine, CounterStep>(c, TOM_JERRY, "baseline", "counter", |_| {
      CounterStep
    });
  }
  if wanted(&format!("{PALLAS_VESTA}-baseline")) {
    register::<PallasEngine, VestaEngine, CounterStep>(
      c,
      PALLAS_VESTA,
      "baseline",
      "counter",
      |_| CounterStep,
    );
  }
  if !wanted(TOM_JERRY) && !wanted(PALLAS_VESTA) {
    return;
  }
  let domain = Arc::new(if cfg!(feature = "bench-384") {
    NistDomain::p384()
  } else {
    NistDomain::new()
  });
  if wanted(TOM_JERRY) {
    register::<TomEngine, JerryEngine, NativeStep>(c, TOM_JERRY, "native", "ecdsa", |index| {
      NativeStep(instance(index))
    });
    register_cycle::<TomEngine, JerryEngine>(c, TOM_JERRY, &domain);
  }
  if wanted(PALLAS_VESTA) {
    register_cycle::<PallasEngine, VestaEngine>(c, PALLAS_VESTA, &domain);
  }
}

criterion_group! {
  name = ecdsa_cycles;
  config = Criterion::default();
  targets = bench_ecdsa_cycles
}
criterion_main!(ecdsa_cycles);
