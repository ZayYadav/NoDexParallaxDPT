# Android compatibility matrix — declared vs verified

Status labels: **DECLARED** (from build/CI configuration), **VERIFIED** (actually run here),
**BLOCKED** (cannot be run on this host).

| Dimension | Status | Evidence / gap |
|---|---|---|
| APK input | DECLARED, end-to-end BLOCKED | `Apk` pipeline + existing CI protect workflow |
| AAB input | DECLARED, end-to-end BLOCKED | `Aab` pipeline; explicit VM rules are APK-only by design |
| Multi-DEX | DECLARED | `classes*.dex` handling in coordinator and payload sealing |
| armeabi-v7a / arm64-v8a | DECLARED, ELF checks in CI | CI `llvm-readelf` RELRO/NOW/NX/export checks |
| x86 / x86_64 shell | NOT SUPPORTED | CI rejects those artifacts |
| API 21+ | DECLARED | `minSdkVersion 21` |
| Android 15 / 16 | DECLARED, device tests BLOCKED | `compileSdk/targetSdk 36` |
| 4 KB / 16 KB pages | DECLARED for shipped SO | `-z,max-page-size=16384` and `.bitcode` page isolation |
| Custom Application / AppComponentFactory | DECLARED | bootstrap mapping tests in JVM suite |
| JNI-heavy apps | DECLARED, device tests BLOCKED | Native hooks + JNI bridge retained |
| Kotlin / Java apps | DECLARED, device tests BLOCKED | DEX-level transformation is language-agnostic |
| Split APK / dynamic features | NOT GUARANTEED | Size-pruning logic assumes a single base package |
| Both certificate-lock modes | Java logic VERIFIED (53+ tests), on-device BLOCKED | `KeystoreLockModeTest`, `ProtectionConfigurationTest` |
| ASan / UBSan / HWASan | BUILD OPTIONS PRESENT, runs BLOCKED | `PARALLAX_ENABLE_SANITIZERS`, `PARALLAX_ENABLE_HWASAN` |
| Hardware Keystore / StrongBox / attestation | NOT IMPLEMENTED | Requires backend + device verification |
| Emulator vs physical device results | NONE RECORDED | No device runs on this host |

Do not treat DECLARED rows as measured results. The gating CI workflow must run the ELF
and protected-APK checks before any release is published.
