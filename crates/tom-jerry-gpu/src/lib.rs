//! Serialized CUDA MSM on Tom/Jerry and Pallas/Vesta commitment bases.
//!
//! Coordinates and scalars use canonical little-endian 32- or 48-byte integers.
//! Points are `x || y`; all-zero coordinates encode the identity. This variable-time
//! backend exposes scalars to the local GPU and CUDA runtime.

use std::{cell::Cell, ffi::c_void, marker::PhantomData, ptr::NonNull};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Curve {
  Tom = 0,
  Jerry = 1,
  Pallas = 2,
  Vesta = 3,
  Tom384 = 4,
  Jerry384 = 5,
}

impl Curve {
  pub fn field_bytes(self) -> usize {
    match self {
      Self::Tom384 | Self::Jerry384 => 48,
      Self::Tom | Self::Jerry | Self::Pallas | Self::Vesta => 32,
    }
  }
}

const ERROR_CAPACITY: usize = 1024;

extern "C" {
  fn tj_gpu_probe(device: i32, error: *mut u8, error_len: usize) -> i32;
  fn tj_gpu_new(
    curve: u32,
    device: i32,
    bases: *const u8,
    count: usize,
    result: *mut *mut c_void,
    error: *mut u8,
    error_len: usize,
  ) -> i32;
  fn tj_gpu_msm(
    context: *mut c_void,
    scalars: *const u8,
    count: usize,
    result: *mut u8,
    error: *mut u8,
    error_len: usize,
  ) -> i32;
  fn tj_gpu_drop(context: *mut c_void);
  fn tj_gpu_fold_key(
    curve: u32,
    device: i32,
    bases: *const u8,
    pairs: usize,
    weights: *const u8,
    output: *mut u8,
    error: *mut u8,
    error_len: usize,
  ) -> i32;
}

fn checked(code: i32, error: &[u8]) -> Result<(), String> {
  if code == 0 {
    return Ok(());
  }
  let end = error
    .iter()
    .position(|&byte| byte == 0)
    .unwrap_or(error.len());
  let message = String::from_utf8_lossy(&error[..end]);
  Err(format!("CUDA MSM error {code}: {message}"))
}

/// Validates the CUDA device and initializes its context and streams.
pub fn probe(device: i32) -> Result<(), String> {
  let mut error = [0; ERROR_CAPACITY];
  // SAFETY: the FFI writes at most the supplied error buffer length.
  let code = unsafe { tj_gpu_probe(device, error.as_mut_ptr(), error.len()) };
  checked(code, &error)
}

/// Folds two equal halves of a Tom-384 or Jerry-384 commitment key.
pub fn fold_key_384(
  curve: Curve,
  device: i32,
  bases: &[[u8; 96]],
  weights: &[[u8; 48]; 2],
) -> Result<Vec<[u8; 96]>, String> {
  fold_key_sized(curve, device, bases, weights)
}

/// Folds two equal halves of a Tom/Jerry commitment key.
///
/// The weights are public IPA transcript scalars. Each output is the weighted
/// sum of the corresponding bases in the two halves.
pub fn fold_key_sized<const S: usize, const P: usize>(
  curve: Curve,
  device: i32,
  bases: &[[u8; P]],
  weights: &[[u8; S]; 2],
) -> Result<Vec<[u8; P]>, String> {
  if matches!(curve, Curve::Pallas | Curve::Vesta) {
    return Err("key folding requires a Tom/Jerry curve".into());
  }
  if S != curve.field_bytes() || P != 2 * S {
    return Err("wrong scalar or base width for selected CUDA curve".into());
  }
  if !bases.len().is_multiple_of(2) {
    return Err("key folding requires two equal base halves".into());
  }
  let mut output = vec![[0u8; P]; bases.len() / 2];
  let mut error = [0; ERROR_CAPACITY];
  // SAFETY: the buffers have fixed point and scalar widths and stay live for the synchronous call.
  let status = unsafe {
    tj_gpu_fold_key(
      curve as u32,
      device,
      bases.as_ptr().cast(),
      output.len(),
      weights.as_ptr().cast(),
      output.as_mut_ptr().cast(),
      error.as_mut_ptr(),
      error.len(),
    )
  };
  checked(status, &error)?;
  Ok(output)
}

/// Owns a device-resident base vector. Calls use prefixes of that vector.
pub struct Msm {
  context: NonNull<c_void>,
  bases_len: usize,
  curve: Curve,
  // The API allows moving ownership, but never concurrent shared access.
  _not_sync: PhantomData<Cell<()>>,
}

// SAFETY: C++ selects the owning CUDA device at each call and drop boundary.
// A process-wide C++ mutex serializes all use of Sppark's shared streams/state.
// `msm` additionally requires exclusive access to this handle.
unsafe impl Send for Msm {}

impl Msm {
  pub fn new(curve: Curve, device: i32, bases: &[[u8; 64]]) -> Result<Self, String> {
    Self::new_sized(curve, device, bases)
  }

  /// Loads canonical affine points of the selected curve, or zero coordinates for identity.
  pub fn new_sized<const P: usize>(
    curve: Curve,
    device: i32,
    bases: &[[u8; P]],
  ) -> Result<Self, String> {
    if P != 2 * curve.field_bytes() {
      return Err("wrong base width for selected CUDA curve".into());
    }
    let mut error = [0; ERROR_CAPACITY];
    let mut context = std::ptr::null_mut();
    // SAFETY: nested byte arrays are contiguous; all buffers live for the
    // synchronous call. C++ copies the bases and returns a uniquely owned handle.
    let code = unsafe {
      tj_gpu_new(
        curve as u32,
        device,
        bases.as_ptr().cast(),
        bases.len(),
        &mut context,
        error.as_mut_ptr(),
        error.len(),
      )
    };
    checked(code, &error)?;
    let context = NonNull::new(context).ok_or("CUDA returned a null MSM context")?;
    Ok(Self {
      context,
      bases_len: bases.len(),
      curve,
      _not_sync: PhantomData,
    })
  }

  pub fn msm(&mut self, scalars: &[[u8; 32]]) -> Result<[u8; 64], String> {
    self.msm_sized(scalars)
  }

  /// Computes an MSM over a prefix of the resident bases.
  pub fn msm_sized<const S: usize, const P: usize>(
    &mut self,
    scalars: &[[u8; S]],
  ) -> Result<[u8; P], String> {
    if S != self.curve.field_bytes() || P != 2 * S {
      return Err("wrong scalar or output width for selected CUDA curve".into());
    }
    if scalars.len() > self.bases_len {
      return Err("MSM scalar count exceeds the loaded base count".into());
    }
    let mut result = [0; P];
    let mut error = [0; ERROR_CAPACITY];
    // SAFETY: the live context is exclusively borrowed, the input is a
    // contiguous scalar slice, and both widths match the selected context.
    let code = unsafe {
      tj_gpu_msm(
        self.context.as_ptr(),
        scalars.as_ptr().cast(),
        scalars.len(),
        result.as_mut_ptr(),
        error.as_mut_ptr(),
        error.len(),
      )
    };
    checked(code, &error)?;
    Ok(result)
  }
}

impl Drop for Msm {
  fn drop(&mut self) {
    // SAFETY: this is the unique live owner; C++ cleanup never unwinds.
    unsafe { tj_gpu_drop(self.context.as_ptr()) }
  }
}
