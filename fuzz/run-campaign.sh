#!/usr/bin/env bash
set -uo pipefail

# Run one or all libFuzzer targets. The corpus is persistent input state;
# campaign logs and crash artifacts are kept in a timestamped output folder.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DURATION="${FUZZ_SECONDS:-300}"
OUT_ROOT="${FUZZ_ARTIFACT_ROOT:-$ROOT/artifacts}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OUT_ROOT/$STAMP"
TARGETS=(protocol_frame protocol_media ipc_wire ipc_service relay_packet)

usage() {
  echo "Usage: $0 [--duration SECONDS] [--output DIR] [TARGET ...]" >&2
  echo "Targets: ${TARGETS[*]}" >&2
}

while (($#)); do
  case "$1" in
    --duration)
      (($# >= 2)) || { usage; exit 2; }
      DURATION="$2"
      shift 2
      ;;
    --output)
      (($# >= 2)) || { usage; exit 2; }
      OUT_ROOT="$2"
      OUT="$OUT_ROOT/$STAMP"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if ! [[ "$DURATION" =~ ^[1-9][0-9]*$ ]]; then
  echo "Duration must be a positive integer number of seconds: $DURATION" >&2
  exit 2
fi

if (($#)); then
  TARGETS=("$@")
fi
for target in "${TARGETS[@]}"; do
  case "$target" in
    protocol_frame|protocol_media|ipc_wire|ipc_service|relay_packet) ;;
    *) echo "Unknown fuzz target: $target" >&2; usage; exit 2 ;;
  esac
done

command -v cargo-fuzz >/dev/null 2>&1 || {
  echo "cargo-fuzz not found; install with: cargo install cargo-fuzz" >&2
  exit 2
}
mkdir -p "$OUT"
printf 'DeskOmega fuzz campaign\nstarted_utc=%s\nduration_seconds=%s\ntargets=%s\n' \
  "$STAMP" "$DURATION" "${TARGETS[*]}" | tee "$OUT/manifest.txt"

cd "$ROOT"
failed=0
for target in "${TARGETS[@]}"; do
  corpus="$ROOT/corpus/$target"
  artifacts="$OUT/$target"
  mkdir -p "$corpus" "$artifacts"
  echo "=== target=$target corpus=$corpus artifacts=$artifacts ===" | tee -a "$OUT/manifest.txt"
  # Keep each target's corpus across runs. Do not clean it: minimized and
  # interesting inputs are part of the reproducible fuzzing state.
  cargo fuzz run "$target" "$corpus" -- \
    "-max_total_time=$DURATION" \
    "-artifact_prefix=$artifacts/" \
    2>&1 | tee "$OUT/$target.log"
  rc=${PIPESTATUS[0]}
  printf 'target=%s exit_code=%s\n' "$target" "$rc" | tee -a "$OUT/manifest.txt"
  if ((rc != 0)); then
    failed=1
  fi
done

printf 'finished_utc=%s\nfailed=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$failed" | tee -a "$OUT/manifest.txt"
echo "Campaign output: $OUT"
exit "$failed"
