# Implementation changelog — 2026-12-07

Ordered by implementation workflow. "Verified" means the command actually ran on this host.

1. Repository audit — cloned `ZayYadav/NoDexParallaxDPT`, inspected Java, C/C++, JNI, DEX/ELF,
   Gradle/CMake, workflows and tests. Verified.
2. Build baseline — `:parallax:test` blocked by missing Android SDK; created SDK-free
   `settings-cli.gradle` + `build-cli.gradle`. Verified: BUILD SUCCESSFUL.
3. Native security audit — full source review with prioritized gap list (maps `%s`, class-name
   overflow, unvalidated ELF/ZIP parsing, JNI ref leaks, VM races, logging of key material).
4. Optional Keystore lock — `--keystore-lock=true|false`, explicit `--keystore` and
   `--key-alias`, fail-closed Mode B, Mode A with zero keystore dependency, rotation digests.
5. Crypto — PAR2 AES-256-GCM config envelope with HKDF-SHA256, CSPRNG nonce, AAD;
   constant-time verification; PAR1 read compatibility; PKCS#7 validation; secure wipe.
6. Payload integrity — unchanged authenticated DEX/code-item vaults; key wipe added on all
   processor paths.
7. Native memory handling — bounded parsers and checked reads in `parallax_util.cpp`,
   `parallax_risk.cpp`, `parallax_bootstrap.cpp`, `rc4.c`, `parallax.cpp`.
8. VM correctness — no semantic changes to classic/four-layer interpreters; thread-safety and
   tighter authentication noted in `SECURITY.md` as remaining work for an NDK-equipped runner.
9. Bootstrap — null `FindClass` guard, `runtimeSecurityState` registered, config decryption
   dual-version support.
10. Authorization — rotation/distribution digest list added; full server-authoritative
    licensing remains optional and unimplemented by design.
11. Build pipeline — pinned JUnit, SBOM task, SDK-free CI step, SBOM artifact upload.
12. Tests — new `ProtectionConfigurationTest` and `NativeHardeningSourceTest`; updated
    `ConfigKeyDerivationTest`. Verified: all `:parallax:test` tasks pass.
13. Gradle/native builds — Java harness verified; full Android/native build UNTESTED (no SDK).
14. Protected artifact tests / signature-mode end-to-end — UNTESTED (no buildable shell here).
15. Performance — not measured; no fabricated numbers.
16. Final report — `SECURITY.md`, updated `README.md`, this changelog.

Unresolved by design: RC4 bitcode legacy cipher, absent backend/Play Integrity modules,
and native build verification. See `SECURITY.md` section 7.

---

## VM / VM4 architecture and security overhaul (same day, second phase)

1. Architecture audit — read classic VM, VM4, selector, transformer, codec, coordinator,
   native dispatch/JNI, DEX parsing, crypto, certificate check, tests and workflows.
2. Explicit IR — `vm/VmIr.java` with `Op`, `Instruction`, `Program`, `Validator` and a
   deterministic reference `Interpreter` matching native arithmetic/branch semantics.
3. Strict validation wired into both the transformer and the VM4 codec, before any DEX
   rewrite or sealed payload is produced.
4. Correctness fix — trampoline emits MOVEs so arguments land in the high registers that
   native `run()` actually reads (previous code broke methods with local registers).
5. Coverage — `vm/VmCoverageReport.java` with honest numerator, reasons, fallbacks and
   per-class/per-package data; `executable/vm-coverage.json` written by the coordinator.
6. Selector — explicit `SUPPORTED_OPCODES` set, per-method rejection reasons,
   `validateConfiguration()`, deterministic caps and duplicate-rule rejection.
7. Native runtime — shared_ptr program snapshots under mutex, publish-after-authentication,
   lock-safe tamper handling, JNI local-ref cleanup, bounded ULEB128 in DEX class-data
   parsing, fixed-size sentinel hash and a once-guarded watchdog.
8. Crypto — standard-library ChaCha20-Poly1305, Ed25519 sign/verify, SHA-256 and an
   Ed25519-signed integrity manifest with canonical serialization. Native integration and
   hardware-backed trust are explicitly NOT IMPLEMENTED.
9. DEX safety — `DexStructureValidator` with overflow-safe section bounds; wired into the
   selector and transformer; 2000-iteration seeded mutation fuzz test.
10. Supply chain — all workflow actions pinned to full SHAs, gitleaks, CodeQL (build-mode
    none), SBOM, SHA-256 artifact manifest and uploaded VM coverage JSON.
11. Verification — 75 JVM tests pass. Native compile, protected-APK integration, device
    matrix and performance benchmarks are BLOCKED on this host (no SDK/NDK/device).

Status details and limitations: `VM_ARCHITECTURE.md`, `VM_COVERAGE.md`,
`ANDROID_COMPATIBILITY.md`, `PERFORMANCE.md`, `SECURITY.md`.
