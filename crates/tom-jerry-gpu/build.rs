use std::env;

fn main() {
  let target = env::var("TARGET").unwrap();
  assert!(
    target.starts_with("x86_64-unknown-linux"),
    "tom-jerry-gpu requires x86_64 Linux and the NVIDIA CUDA toolkit"
  );
  println!("cargo:rerun-if-changed=cuda");
  println!("cargo:rerun-if-changed=vendor/sppark");
  println!("cargo:rerun-if-env-changed=NVCC");
  println!("cargo:rerun-if-env-changed=CATD_CUDA_ARCH");
  let arch = env::var("CATD_CUDA_ARCH").unwrap_or_else(|_| "native".into());
  if arch == "native" {
    println!("cargo:rerun-if-env-changed=CUDA_VISIBLE_DEVICES");
  }
  cc::Build::new()
    .cuda(true)
    .cudart("shared")
    .std("c++17")
    .flag("--std=c++17")
    .opt_level(3)
    .include("vendor/sppark")
    .include("cuda")
    .flag(format!("-arch={arch}"))
    .flag("--expt-relaxed-constexpr")
    .flag("-Xcompiler")
    .flag("-pthread")
    .file("cuda/msm.cu")
    .compile("tom_jerry_gpu");
  println!("cargo:rustc-link-lib=pthread");
}
