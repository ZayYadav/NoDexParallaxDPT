# ParallaxDPT Ultra Security Engine — Security Report

Date: 2026-12-07. Scope: `ZayYadav/NoDexParallaxDPT` only. No other packing framework integrated.

## 1. Verification status

| Item | Status | Evidence |
|---|---|---|
| CLI unit tests (crypto, config, profiles, lock modes, VM IR, coverage, DEX fuzz, source invariants) | **SUCCESS** | `./gradlew -c settings-cli.gradle :parallax:test` — BUILD SUCCESSFUL, 75 tests, 0 failures |
| Keystore lock digest extraction + fail-closed cases | **SUCCESS** | `KeystoreLockModeTest` against the repository's test-only debug keystore |
| Dependency SBOM generation | **SUCCESS** | `executable/sbom.json`, CycloneDX 1.5 |
| Full Android shell build (`:shell:assembleRelease`) | **UNTESTED** | No Android SDK/NDK/CMake on this host |
| Native ELF hardening verification | **UNTESTED** | Requires NDK `llvm-readelf` on built artifacts |
| Protected APK end-to-end run | **UNTESTED** | Requires built shell + Android device |
| Performance before/after benchmark | **NOT MEASURED** | No runnable release shell on this host |

Nothing above is reported as verified unless the command was actually executed.

### VM / VM4 overhaul (second work phase)

| Item | Status |
|---|---|
| Explicit IR, strict validator, reference interpreter, 500-iteration semantic property test | **SUCCESS** (`VmIrTest`) |
| Honest coverage accounting, per-class/per-package JSON, unsupported reasons | **SUCCESS** (`VmCoverageReportTest`) |
| Deterministic selector with explicit opcode set and rejection reasons | **IMPLEMENTED / JVM-tested** |
| Trampoline argument-register correctness fix | **IMPLEMENTED**, device verification **BLOCKED** |
| Native VM publish-after-auth, shared_ptr snapshot, bounded ULEB128, sentinel/watchdog fixes | **IMPLEMENTED**, native compile **BLOCKED** |
| ChaCha20-Poly1305, Ed25519, signed SHA-256 manifests | **SUCCESS** (`ModernCryptoTest`) |
| Native integration of Ed25519 / ChaCha20 | **NOT IMPLEMENTED** |
| Hardware Keystore / StrongBox / Attestation / Play Integrity | **NOT IMPLEMENTED** |
| Server licensing / revocation / token renewal | **NOT IMPLEMENTED** |
| Signed build provenance | **NOT IMPLEMENTED** |
| Workflow action SHA pinning, gitleaks, CodeQL, SHA-256 manifest | **IMPLEMENTED / source-verified** (`SupplyChainSourceTest`) |
| Device compatibility matrix and performance benchmarks | **BLOCKED** (no SDK/NDK/device) |

Details: `VM_ARCHITECTURE.md`, `VM_COVERAGE.md`, `ANDROID_COMPATIBILITY.md`, `PERFORMANCE.md`.

## 2. Implementation changelog (file by file)

### Processor (Java)

- `util/CryptoUtils.java` — added HKDF-SHA256 (RFC 5869), AES-256-GCM encrypt/decrypt,
  CSPRNG nonce generation, constant-time equality, secure wipe, strict input validation,
  and a versioned config envelope reader. PAR1 stays decryptable; new writes are PAR2.
- `util/KeyUtils.java` — unchanged generation logic; root key is wiped by callers.
- `config/ProtectionSettings.java` (new) — STANDARD/ADVANCED/ULTRA profiles and the
  non-negotiable default-on switches. Destructive responses are forced off.
- `config/ShellConfig.java` — config version, profile, keystore-lock flag, authorized
  certificate digest list, authenticated-metadata serialization, and credential-redacted
  `toString()` for both `ShellConfig` and `SignatureConfig`.
- `config/Const.java` — CLI constants for `--keystore-lock`, `--keystore`, `--key-alias`,
  `--protection-profile`, `--authorized-sign`.
- `Parallax.java` — strict boolean parsing for lock mode (invalid values are rejected, not
  downgraded), digest validation (64 hex chars), and propagation of all new options to
  APK/AAB builders. Existing options preserved.
- `builder/AndroidPackage.java` — Mode A/Mode B separation; locked mode requires an
  explicit keystore and fails closed; certificate digest bound to authenticated config;
  no bundled-keystore identity fallback; profile application; key material wiped;
  plaintext config logging removed; workspace dirs created with POSIX 0700.
- `builder/Apk.java` / `builder/Aab.java` — build-bound key wiped after protection.
- `util/FileUtils.java` — owner-only permissions for protection workspaces where POSIX
  is available.
- `util/KeystoreUtils.java` (new) — credential-safe certificate digest extraction used by
  locked mode and covered by `KeystoreLockModeTest`.
- `parallax/build.gradle` — pinned JUnit 4.13.2, CycloneDX-style SBOM task.
- `settings-cli.gradle`, `build-cli.gradle` (new) — SDK-free CLI test harness.

### Runtime (C/C++)

- `parallax_crypto.cpp/.h` — HKDF-SHA256 implementation, zeroization, constant-time
  PKCS#7 validation for the legacy CBC reader, IV wipe.
- `parallax.cpp` — PAR2 config decryption (AES-256-GCM + HKDF + AAD), PAR1 compatibility,
  key-material logging removed, authorized certificate digests parsed, rotation-aware
  signature verification call, null `FindClass` guard, `runtimeSecurityState` registered.
- `parallax_risk.cpp` — signature verification accepts locked + rotation digests using
  constant-time comparison under a mutex; JNI local refs released via RAII; certificate
  bytes null-checked; 32-bit zip length overflow guarded.
- `parallax_util.cpp/.h` — bounded `/proc/self/maps` parsing (`%127s`), capacity-aware
  `parseClassName`, validated ELF header/section tables, bounds-checked string tables,
  checked ZIP entry size/read with actual byte count, overflow-safe length checks.
- `parallax_bootstrap.cpp` — reject lengths that cannot fit the RC4 signed-int API, wipe
  decrypted plaintext and cipher state.
- `rc4/rc4.c` — null/zero-length guards.
- `CMakeLists.txt` — guarded ARM64 PAC/BTI, opt-in sanitizer build, opt-in non-icall CFI,
  linker hardening also applied to Debug builds.

### CI / docs

- `.github/workflows/build.yml` — SDK-free CLI tests and SBOM step; SBOM uploaded.
- `README.md` — rewritten with modes, profiles, CLI, compatibility, limitations.
- `SECURITY.md`, `IMPLEMENTATION_CHANGELOG.md` — this report and the change index.

## 3. Cryptographic report

| Purpose | Construction | Notes |
|---|---|---|
| Config envelope (new) | `PAR2 \|\| nonce[12] \|\| AES-256-GCM(ciphertext\|\|tag[16])` | Fresh CSPRNG nonce per write. Key = HKDF-SHA256(build master, `Parallax/config/v2/encryption`). AAD = magic \|\| nonce \|\| `Parallax/config/v2/aad`, so header swaps are rejected. |
| Config envelope (legacy read) | `PAR1 \|\| AES-256-CBC \|\| HMAC-SHA256` | Constant-time tag check and strict PKCS#7 validation. Read-only; never written. |
| Code-item payload | `MAGIC \|\| length \|\| nonce[12] \|\| AES-256-GCM` | Already present; key = HMAC-SHA256 with build-bound label, AAD includes plaintext length. |
| DEX ZIP payload | keyed HMAC-SHA256 in ZIP comment | Already present; verified natively before restoration. |
| Key derivation | HKDF-SHA256 / HMAC-SHA256 with distinct labels | Domain separation verified by `ProtectionConfigurationTest.hkdfProducesDomainSeparatedKeys`. |
| Native bitcode | RC4 | **Legacy weakness.** Kept only because the native loader must decrypt in step. Migrate both sides together. |

No custom cryptographic algorithms were introduced. No client key is claimed to be safe
from the device owner. Invalid or unauthenticated envelopes are rejected before processing.

## 4. Native security validation

Implemented and source-verified (tests in `NativeHardeningSourceTest`):

- Full RELRO, BIND_NOW, NX stack, hidden visibility, section GC, 16 KB page alignment.
- Guardrails against reintroducing unbounded maps parsing or capacity-free class-name parsing.
- Validated ELF parsing, ZIP read bounds, checked allocation, zeroization, bounded RC4.
- Constant-time signature comparison, JNI local-ref cleanup, thread-safe signature cache.
- Opt-in PAC/BTI, ASan/UBSan and non-icall CFI build switches.

Not verified on this host: actual compiler acceptance of the new flags, runtime behavior of
the patched native loader, ASan/UBSan findings, and release ELF symbol exports. These need
an SDK/NDK runner. The CI workflow already performs the ELF checks once artifacts exist.

## 5. Compatibility report

Declared by existing configuration: APK/AAB, multi-DEX, ARMv7 + ARM64, API 21+, compile/target
SDK 36, 16 KB page layout, custom Application/ComponentFactory/JNI, Kotlin/Java. Not built or
tested here: x86/x86_64, split APK/dynamic features, Flutter/React Native specifics.

## 6. Performance

No before/after numbers are fabricated. Changes that could affect performance: one extra
HKDF (two HMACs) and one random nonce per protection run; AES-GCM replaces CBC+HMAC for the
small config payload (usually faster); source-level checks and test harness add no runtime
cost to the protected app. Measure startup/CPU/memory with a release shell before release.

## 7. Remaining limitations

1. Client-side protection cannot resist a privileged device owner; never place permanent
   secrets or server-side authorization decisions in the client.
2. Backend licensing, Play Integrity and short-lived credentials are specified as optional
   architecture but are not implemented in this standalone engine.
3. RC4 bitcode obfuscation is legacy; planned AEAD migration requires changing both Java
   writer and native loader, which cannot be validated without the NDK here.
4. Native patches and CMake flags are unbuilt on this host; CI must be the gate.
5. AI-assisted reverse engineering cannot be made universally impossible; the engine raises
   cost through authenticated payloads and native hardening, not by sabotaging analysis tools.
