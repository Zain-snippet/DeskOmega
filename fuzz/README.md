# DeskOmega coverage-guided fuzzing

The five `libfuzzer-sys` targets in `fuzz_targets/` require a supported LLVM/libFuzzer toolchain. The supported CI runner is Ubuntu with Rust nightly and `cargo-fuzz`; Windows GNU/MinGW is not supported by the Windows C++ shim used by `libfuzzer-sys`. The deterministic `fuzz_smoke` tests remain runnable on the Windows workspace toolchain.

## Install and run

From the repository root on Linux or macOS with a working LLVM toolchain:

```sh
rustup toolchain install nightly --component rust-src
cargo install cargo-fuzz --locked
cargo test -p fuzz_smoke
./fuzz/run-campaign.sh --duration 300
```

Run only selected targets, or choose another duration/output root:

```sh
./fuzz/run-campaign.sh --duration 1800 protocol_frame ipc_wire
FUZZ_ARTIFACT_ROOT="$PWD/fuzz/artifacts" ./fuzz/run-campaign.sh --duration 3600 relay_packet
```

The script runs these targets: `protocol_frame`, `protocol_media`, `ipc_wire`, `ipc_service`, and `relay_packet`. It continues after a target failure, records exit codes in a per-run `manifest.txt`, and returns nonzero if any target fails. Each target log and libFuzzer crash artifact is preserved under `fuzz/artifacts/<UTC timestamp>/<target>/`.

Equivalent single-target command (from `fuzz/`):

```sh
mkdir -p corpus/protocol_frame artifacts/manual/protocol_frame
cargo +nightly fuzz run protocol_frame corpus/protocol_frame -- \
  -max_total_time=300 \
  -artifact_prefix="$PWD/artifacts/manual/protocol_frame/"
```

## Corpus and crash handling

- Persistent seed corpora live in `fuzz/corpus/<target>/`; add minimized, useful regression seeds there. The campaign runner never cleans a corpus.
- `fuzz/artifacts/` is generated output and is intentionally ignored by Git. Preserve the whole timestamped folder as a CI artifact or attach it to the bug report before cleanup.
- A libFuzzer crash artifact is a reproducible input. Minimize it with `cargo +nightly fuzz tmin <target> <artifact>` when possible, add the minimized file to the target corpus, and add a focused regression/unit test before fixing the bug.
- The script's artifact folders contain per-target logs and a manifest even when a target exits nonzero. Keep the toolchain versions and exact command in reports for reproducibility.

## CI

`.github/workflows/ci.yml` runs deterministic smoke tests on Windows and compiles/runs time-bounded coverage-guided campaigns on Ubuntu. CI uploads campaign outputs even on failure. Local Windows fuzz runs may fail to compile `libfuzzer-sys` if using MinGW; use Ubuntu/macOS or a correctly configured MSVC+ASan toolchain instead.
