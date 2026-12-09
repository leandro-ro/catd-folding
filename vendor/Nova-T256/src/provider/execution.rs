//! CPU or CUDA proving, independent of proof and parameter formats.

#[cfg(feature = "gpu")]
use {
  once_cell::sync::OnceCell,
  rayon::{ThreadPool, ThreadPoolBuilder},
  std::{io, sync::Arc},
};

#[cfg(feature = "gpu")]
thread_local! {
  static GPU: std::cell::RefCell<std::sync::Weak<super::gpu::GpuContext>> = const { std::cell::RefCell::new(std::sync::Weak::new()) };
}

#[cfg(feature = "gpu")]
static NORMAL_POOL: OnceCell<ThreadPool> = OnceCell::new();

/// CPU execution is the default. CUDA handles share an owned worker pool and GPU context.
/// Neither backend changes circuits, parameters, transcripts or proof encodings.
#[derive(Clone, Debug, Default)]
pub struct ProverExecution {
  #[cfg(feature = "gpu")]
  pool: Option<Arc<ThreadPool>>,
  #[cfg(feature = "gpu")]
  gpu_device: Option<i32>,
  // Workers borrow this context; asynchronous TLS teardown must not own CUDA cleanup.
  #[cfg(feature = "gpu")]
  gpu: Option<Arc<super::gpu::GpuContext>>,
}

impl ProverExecution {
  /// Use the existing CPU path, including when nested inside CUDA proving.
  pub fn normal() -> Self {
    Self::default()
  }

  /// Use CUDA for large Tom/Jerry and Pallas/Vesta MSMs with an explicit CPU worker budget.
  /// The budget does not set CPU affinity. Initialization fails before selection;
  /// runtime GPU failures panic and require discarding the failed operator.
  #[cfg(feature = "gpu")]
  pub fn cuda(threads: usize, device: i32) -> io::Result<Self> {
    validate_threads(threads)?;
    let gpu = Arc::new(super::gpu::GpuContext::new(device).map_err(io::Error::other)?);
    let weak_gpu = Arc::downgrade(&gpu);
    let pool = build_pool(threads, |builder| {
      builder
        .start_handler(move |_| GPU.with(|context| *context.borrow_mut() = weak_gpu.clone()))
        .build()
    })?;
    Ok(Self {
      pool: Some(Arc::new(pool)),
      gpu_device: Some(device),
      gpu: Some(gpu),
    })
  }

  /// CUDA's CPU worker budget; `None` for the ambient CPU execution policy.
  pub fn threads(&self) -> Option<usize> {
    #[cfg(feature = "gpu")]
    if let Some(pool) = &self.pool {
      return Some(pool.current_num_threads());
    }
    None
  }

  /// Selected CUDA device; `None` for CPU execution.
  pub fn gpu_device(&self) -> Option<i32> {
    #[cfg(feature = "gpu")]
    {
      self.gpu_device
    }
    #[cfg(not(feature = "gpu"))]
    None
  }

  /// Run work under this policy. Explicit Normal scopes keep setup and verification on CPU.
  pub fn run<R: Send>(&self, operation: impl FnOnce() -> R + Send) -> R {
    #[cfg(feature = "gpu")]
    {
      if let Some(pool) = &self.pool {
        // Retain ownership until all work, including nested Rayon work, completes.
        debug_assert!(self.gpu.is_some());
        return pool.install(operation);
      }
      if with_gpu(|_| ()).is_some() {
        return NORMAL_POOL
          .get()
          .expect("CUDA construction prepares Normal execution")
          .install(operation);
      }
    }
    operation()
  }
}

#[cfg(feature = "gpu")]
fn validate_threads(threads: usize) -> io::Result<()> {
  if threads == 0 || threads > rayon::max_num_threads() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "CUDA worker count must be between 1 and rayon's maximum",
    ));
  }
  Ok(())
}

#[cfg(feature = "gpu")]
fn build_pool(
  threads: usize,
  build: impl FnOnce(ThreadPoolBuilder) -> Result<ThreadPool, rayon::ThreadPoolBuildError>,
) -> io::Result<ThreadPool> {
  validate_threads(threads)?;
  NORMAL_POOL.get_or_try_init(|| ThreadPoolBuilder::new().build().map_err(io::Error::other))?;
  build(ThreadPoolBuilder::new().num_threads(threads)).map_err(io::Error::other)
}

#[cfg(feature = "gpu")]
pub(super) fn with_gpu<R>(operation: impl FnOnce(&super::gpu::GpuContext) -> R) -> Option<R> {
  GPU
    .with(|context| context.borrow().upgrade())
    .map(|context| operation(&context))
}

#[cfg(all(test, feature = "gpu"))]
mod tests {
  use super::*;
  use rayon::prelude::*;

  #[test]
  #[ignore = "requires a CUDA device"]
  fn gpu_context_is_released_with_last_execution_handle() {
    let execution = ProverExecution::cuda(4, 0).unwrap();
    let weak = Arc::downgrade(execution.gpu.as_ref().unwrap());
    execution.run(|| {
      assert!(rayon::broadcast(|_| with_gpu(|_| ()).is_some())
        .into_iter()
        .all(|v| v));
    });
    let cloned = execution.clone();
    drop(execution);
    assert!(weak.upgrade().is_some());
    drop(cloned);
    assert!(
      weak.upgrade().is_none(),
      "worker TLS must not retain the GPU context"
    );
  }

  #[test]
  #[ignore = "requires a CUDA device"]
  fn gpu_workers_nested_normal_and_panics_are_isolated() {
    let gpu = ProverExecution::cuda(4, 0).unwrap();
    let normal = ProverExecution::normal();
    assert_eq!(normal.threads(), None);
    assert_eq!(normal.gpu_device(), None);
    assert_eq!(gpu.threads(), Some(4));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      gpu.run(|| panic!("test"));
    }))
    .is_err());
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
      scope.spawn(|| {
        gpu.run(|| {
          barrier.wait();
          assert!((0..128).into_par_iter().all(|_| with_gpu(|_| ()).is_some()));
          normal.run(|| {
            assert!(rayon::broadcast(|_| with_gpu(|_| ()).is_none())
              .into_iter()
              .all(|v| v));
          });
          assert!(with_gpu(|_| ()).is_some());
        })
      });
      normal.run(|| {
        barrier.wait();
        assert!((0..128).into_par_iter().all(|_| with_gpu(|_| ()).is_none()));
      });
    });
    assert!(with_gpu(|_| ()).is_none());
  }

  #[test]
  fn gpu_invalid_configuration_and_pool_failure() {
    for threads in [0, usize::MAX] {
      assert_eq!(
        ProverExecution::cuda(threads, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
      );
    }
    let result = build_pool(1, |builder| {
      builder
        .spawn_handler(|_| Err(io::Error::other("injected spawn failure")))
        .build()
    });
    assert!(result
      .unwrap_err()
      .to_string()
      .contains("injected spawn failure"));
    assert!(with_gpu(|_| ()).is_none());
    ProverExecution::normal().run(|| assert!(with_gpu(|_| ()).is_none()));
  }
}
