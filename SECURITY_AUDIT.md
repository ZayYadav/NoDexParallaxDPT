# Security audit — Ultra-Hard Protection V2

Branch: `hard/ultra-seal-v2`  
Scope: APK protection pipeline (Java builder + native shell + build-time seal).  
Baseline: `hard/one-way-seal` (commit `fd64c5c`).

This audit is deliberately evidence-based: each finding names the code path that was
inspected and the change that was made. It does not claim that a client-side packer can
stop kernel-level instrumentation; see **Residual risk** at the end.

## 1. Signing compatibility audit

Requirement: protected APKs must be signable with any certificate, including re-signing
after protection, with v1/v2/v3/v4 schemes, debug or release keys. Runtime payload
authentication must not depend on the signing identity.

Findings and fixes:

- `Parallax.java` rejected `-x/--no-sign` for `--one-way` with the message “the runtime
  pins the signing certificate”. That was false: `AndroidPackage.protect()` only sets
  `app_sign_sha256` when `--verify-sign` or `--expect-sign` is supplied. The rejection is
  removed, so a one-way build can be left unsigned for an external `apksigner` run.
- The `--one-way` help text said “force signature pinning”. It now states that the
  certificate is **not** pinned unless explicitly requested, and that re-signing is
  supported.
- `AndroidPackage` defaults: `sign=true`, `verifySign=false`, `oneWaySeal=false`.
  `shellConfig.setAppSignSha256(...)` is only called for an explicit pin.
- `shell/src/main/cpp/parallax.cpp` reads `app_sign_sha256` from the encrypted config and
  calls `verifyAppSignature(...)` only when the value is non-empty. An empty value means
  “any certificate”.
- Payload keys are derived from the per-build 16-byte key (`KeyUtils.generateKey()`),
  not from the APK signature. Re-signing does not invalidate the protected DEX.
- Signing is attempted up to four times in `AndroidPackage.buildPackage`; if signing was
  requested and fails, a one-way build aborts. `-x` intentionally skips that requirement.

Result: default one-way output has `certificate_pinned=false`, can be re-signed with any
keystore, and still fails closed on payload tampering.

## 2. Payload authenticity

- The hollowed DEX ZIP gets an HMAC-SHA256 tag in its ZIP comment
  (`Apk.authenticateCompactDexZip`, `PXH1:` prefix) keyed from the build key.
- The native loader verifies the tag before restoration (`compactDexPayload` comment and
  shell policy).
- The PCI3 method vault uses AES-256-GCM with a fresh random 12-byte nonce per build
  (`sealCodeItemPayload`), AAD bound to the plaintext length, and a key derived with
  HMAC-SHA256 from the build key plus the manifest build key.
- Plaintext, compressed bytes, payload key and AAD are zero-filled immediately after
  encryption.
- Runtime instruction stream: classic VM programs are encrypted with a per-program
  HMAC-SHA256 keystream and keyed tag; each opcode is decoded one at a time from
  ciphertext and the short-lived plaintext is wiped.

## 3. PCI3 vault review

Files: `parallax/.../builder/Apk.java`, `shell/src/main/cpp/dex/CodeItem.cpp`,
`shell/src/main/cpp/dex/MultiDexCode.cpp`.

Verified:

- Envelope is magic/length/nonce/ciphertext; release builds reject unsealed sidecars and
  fail closed (`PARALLAX_SECURITY_PAYLOAD_TAMPER_BIT`).
- Nonce is generated with `SecureRandom`, 12 bytes, never reused by construction.
- Decrypted vault is placed in an anonymous private mapping with one `PROT_NONE` guard
  page before and after the data; `roundUpToPage` checks overflow.
- `MADV_DONTDUMP`, `MADV_DONTFORK` and best-effort `mlock` reduce accidental copies.
- Runtime per-method nonce/tag derivation mixes a monotonic counter, method index, pid and
  address salt; material and derived keys are wiped with `secure_zero`.
- `MultiDexCode::init` is idempotent for repeated initialization and re-verifies the
  authenticated envelope before parsing.

Residual: a root process with `process_vm_readv`/ptrace can read the decrypted vault after
the app asks for it. The guard pages and dump flags raise the cost, not the ceiling.

## 4. Native and JNI boundaries

- Watchdog (`parallax_hardening.cpp`) re-checks the native `.text` hash and re-poisons
  in-memory DEX headers on a jittered schedule; the double seal (`PXSEAL01` plain,
  `PXSEAL02` XOR-masked) must both agree.
- Foreign DEX tripwire scans private writable anonymous mappings, skips the shell's own
  registered buffers and Dalvik bookkeeping, and poisons foreign DEX checksum/SHA-1
  fields. A repaired header kills the process.
- `refreshInMemoryDexPoison()` fails closed if the live magic/version changes instead of
  silently skipping.
- Workspace artifacts are overwritten and unlinked; `zip_data` and compressed DEX buffers
  are zeroed before release.

## 5. Coverage and mandatory gate

New build-time components:

- `ProtectionReport` records total/excluded/DPT-protected/deferred/duplicate-code methods,
  VM total/eligible/routed/deferred/unsupported, signing mode, and every audit result.
- `--one-way` writes `<output>.security.json` and `<output>.security.txt` next to the APK.
- `MandatoryMethods` implements `--mandatory-methods <file>`: canonical signatures (one
  per line, `#` comments) must be covered by a VM rule or by DPT extraction, otherwise
  `Apk.protect()` throws and the build fails.
- `DexUtils.methodSignature(...)` produces the same `Lclass;->name(params)ret` format used
  by `AutomaticVmSelector` and `HighValueVmTransformer`.
- `AutoCriticalAnalyzer` inspects every DEX file and ranks methods structurally (APIs,
  entry points, call graph, literals, branches, try blocks, size) as HIGH, MEDIUM, LOW or
  EXCLUDED. Obfuscated names are not treated as proof; only framework lifecycle names
  are recognized because applications cannot rename them.
- `AutomaticVmSelector` consumes that ranking. HIGH methods that pass the existing
  native VM opcode/type checks are routed to VM4; other HIGH methods stay on DPT.
- VM coverage is evidence-based: `MandatoryMethods.recordVmVerified(...)` and
  `ProtectionReport.recordVmSignatures(...)` run only after the encrypted native payload
  was written. A selected but failed conversion therefore cannot satisfy a gate or
  inflate coverage.
- `ProtectionReport.auto_critical` records totals, per-confidence counts, VM/DPT/
  unprotected HIGH counts, reason counts, fallbacks, unresolved HIGH signatures, and a
  bounded selection manifest. `--strict-auto` fails the build on unresolved HIGH;
  compatible mode records the risk and continues.
- `DexUtils` now always collects concrete protected signatures (even when no mandatory
  list is loaded), and `Apk.protect()` applies the auto-critical policy before
  `MandatoryMethods.verify()`.

Deferred methods are reported, not hidden: the report names the counts and the audit
section records the gate result.

## 6. Gradle, packaging and CI

- Release shell builds `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`; unused ABIs are
  pruned only when the input APK declares native libraries.
- The post-link seal script runs from the shell module and fails the build when either
  `.data.parallax_seal` marker is missing, so a stripped seal cannot silently pass.
- The Java builder is compiled with Java 11 and the `parallax` jar embeds runtime
  dependencies; `:parallax:test` runs all unit tests in CI.
- The built-in debug keystore is intentionally public (`signPackageDebug`). Production
  builds should pass a private keystore via `protect-config.json` or use `-x` and sign
  externally.
- No private keys or per-app secrets are committed. The runtime build key is generated
  per protection run (`KeyUtils.generateKey`) and patched into the native library.

## 7. Tests added

- `ProtectionReportTest` — JSON/text generation, coverage math, unpinned signing,
  unsigned output.
- `MandatoryMethodsTest` — DPT coverage passes, verified VM evidence passes, a selected
  but untransformed VM rule fails, wildcard matching passes, missing method fails, and an
  empty list is rejected.
- `AutoCriticalAnalyzerTest` — obfuscated crypto is HIGH, ordinary arithmetic is LOW,
  lifecycle entry points and call-graph reachability are recognized, and multidex input
  is combined.
- `SigningCompatibilityTest` — the default config serializes no `app_sign_sha256`
  (any-certificate mode); an explicit pin is serialized for runtime verification.
- Existing `CodeItemPayloadCryptoTest` covers AES-GCM round-trip, ciphertext/tag
  tampering, and a wrong nonce size (bounds/validation).
- Existing `OneWaySealTest` still covers already-protected input, leaked original DEX,
  keep-classes DEX, and secure deletion. The seal file remains readable as
  `ONE-WAY SEAL v1` and now records `seal_profile=one-way-v2` plus the report path.
- CI additionally re-signs the sealed APK with a second, unrelated keystore and runs
  `apksigner verify`, proving certificate-independence end to end.

## 8. Verification

Local Termux has no Gradle/NDK, so every build and test runs in GitHub Actions:

```shell
gh run list --branch hard/ultra-seal-v2
gh run watch <run-id> --exit-status --interval 15
```

Review `<output>.security.json` after a build; `certificate_pinned` must be `false` unless
you passed `--verify-sign`/`--expect-sign`, and all `audit[].ok` entries must be `true`.

## 9. Residual risk (honest limits)

- Root + ptrace/`process_vm_readv` can read decrypted DEX/method bodies at runtime.
- A determined analyst can patch the native checks; the watchdog and double seal raise the
  cost and catch naive patches, not a skilled RE with unlimited time.
- The original unprotected APK can always be re-signed and installed instead.
- Third-party/framework classes excluded by compatibility rules keep their bodies in the
  hollowed dex; the report's `excluded` count makes this visible.
- Server-side execution is the only way to make secrets truly unrecoverable on-device.
