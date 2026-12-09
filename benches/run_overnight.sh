#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
mode=cpu
cycles=(384)
usage="Usage: $0 [--gpu] [--cycle 256|384|both]"
while (( $# )); do
  case "$1" in
    --gpu) mode=gpu ;;
    --cycle)
      case "${2:-}" in
        256|384) cycles=("$2") ;;
        both) cycles=(256 384) ;;
        *) echo "$usage" >&2; exit 2 ;;
      esac
      shift ;;
    --help) echo "$usage"; exit 0 ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  shift
done
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
depths=(16 24 32)
benchmarks=(auth_dict_custom auth_dict_mdoc)
cooldown_seconds=120

cool_down() {
  local remaining
  for ((remaining = cooldown_seconds; remaining > 0; remaining--)); do
    printf '\rCooling down before the next run: %d:%02d remaining' \
      "$((remaining / 60))" "$((remaining % 60))"
    sleep 1
  done
  printf '\rCooldown complete. Starting the next run.          \n'
}

metadata() {
  printf 'Cycle: Tom/Jerry-%s; backend: %s; run: %s\n' "$cycle" "$mode" "$run_id"
  rustc --version
  if [[ "$mode" == gpu ]]; then
    printf 'CUDA logical device 0\n'
    if command -v nvidia-smi >/dev/null; then
      nvidia-smi --query-gpu=index,name,driver_version --format=csv
    fi
  fi
}

cd "$repo_root"
for cycle in "${cycles[@]}"; do
  if [[ "$cycle" != "${cycles[0]}" ]]; then cool_down; fi
  bench_command=(cargo bench --locked --no-default-features)
  if [[ "$mode" == gpu ]]; then bench_command+=(--features gpu); fi
  if [[ "$cycle" == 384 ]]; then bench_command+=(--features bench-384); fi
  results_dir="$repo_root/benches/$cycle/$mode"
  mkdir -p "$results_dir"
  for depth in "${depths[@]}"; do
    for benchmark in "${benchmarks[@]}"; do
      output="$results_dir/${benchmark}-depth-${depth}-${run_id}.txt"
      printf 'Running %s at depth %s; writing %s\n' "$benchmark" "$depth" "$output"
      (
        metadata
        CATD_DEPTH="$depth" \
          CATD_SAMPLES=100 \
          CATD_CHECKPOINT_SAMPLES=100 \
          CATD_DEPLOYMENT_SAMPLES=100 \
          "${bench_command[@]}" --bench "$benchmark"
      ) 2>&1 | tee "$output"
      cool_down
    done
  done

  output="$results_dir/ecdsa_cycles-${run_id}.txt"
  printf 'Running ECDSA folds; writing %s\n' "$output"
  (
    metadata
    unset CURVE
    ECDSA_CYCLES_SAMPLES=100 "${bench_command[@]}" --bench ecdsa_cycles
  ) 2>&1 | tee "$output"
done
