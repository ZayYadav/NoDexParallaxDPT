# Performance methodology — no fabricated numbers

No release shell could be built on this host (no Android SDK/NDK/CMake), so **no
before/after benchmark was executed**. This document defines the measurement protocol for a
device-equipped runner and records only design-level cost changes.

## Design-level changes with measurable effect

| Change | Expected direction | How to measure |
|---|---|---|
| HKDF (two HMAC-SHA256) + one CSPRNG nonce per config write | tiny one-off build-time cost | CLI wall time with/without `VmIr` validation |
| AES-256-GCM config instead of CBC+HMAC | usually faster for the small config payload | microbenchmark on the processor JVM |
| `shared_ptr` snapshot in VM dispatch | one atomic refcount increment per JNI call | `perf`/Traceview on `hvi/hvv` trampolines |
| MOVE instructions in trampoline | +1..4 instructions per virtualized call | method-level timing on device |
| Trampoline argument fix | correctness fix; may change measured results | differential timing vs original method |
| Deterministic ULEB128 bounds in `patchClass` | small per-class parsing cost | class-load latency trace |
| Coverage JSON write | build-time only | CLI wall time |

## Required device benchmark

1. Build release shell and CLI with the pinned CI toolchain.
2. Select representative APKs: small Java, large multi-DEX, Kotlin, JNI-heavy, threaded.
3. For each: original APK and protected APK, `ULTRA` profile, both lock modes where relevant.
4. Measure: cold-start to first frame (30 runs, median/p95), process RSS at 60 s,
   CPU time over a fixed workload, `hvi/hvv` call latency, APK size delta, battery drain over
   a fixed loop, ANR/crash counts, frame-time p95.
5. Record emulator and physical-device results separately with OS build and ABI.
6. Publish the raw data beside `vm-coverage.json`; never report a number that was not run.

Until these runs exist, all performance claims in this project are **NOT MEASURED**.
