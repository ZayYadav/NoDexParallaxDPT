# ParallaxDPT VM / VM4 architecture — before and after

Date: 2026-12-07. Scope: `ZayYadav/NoDexParallaxDPT` only.

## 1. Before (audited baseline)

- Translation went `Dalvik instruction -> VmOp -> sealed payload`. There was no named IR,
  no standalone validator and no reference interpreter.
- `HighValueVmTransformer` and `AutomaticVmSelector` each carried their own copy of the
  supported-opcode list. The lists could drift silently.
- The JNI trampoline passed arguments in registers `1..params`, while both native runtimes
  load parameters at `registers - parameters`. Methods with local registers received the
  wrong arguments.
- Classic VM and VM4 kept `g_programs` and `g_payload_present` as unguarded globals read
  outside `g_load_mutex`; `tamper()` cleared the map from JNI threads with no lock.
- `g_payload_present` was set as soon as a payload entry was found, before AES-GCM
  authentication and structural validation.
- Native ULEB128 decoding had no length parameter and could read past class_data.
- The runtime guard hashed 64 bytes starting at a short function's address.
- Coverage was only a log line (`VM=.. VM4=.. selected=.. eligible=..`). Unsupported methods
  were not recorded with reasons; there was no per-class/per-package accounting.
- Workflows used floating action tags (`@v4`).

## 2. After (implemented)

### Compiler pipeline

```
Dalvik DEX
  -> raw DEX structural validation (DexStructureValidator)
  -> instruction eligibility (AutomaticVmSelector.SUPPORTED_OPCODES)
  -> explicit IR (VmIr.Program / Instruction / Op)
  -> VmIr.Validator (registers, targets, opcodes, return contract)
  -> VmOp translation
  -> sealed payload (AES-256-GCM, versioned envelope)
  -> classic VM or VM4 native runtime
```

- `VmIr.java` is the single canonical instruction definition. Opcode numbers stay in sync
  with both native enums; `Op.registerOperands()` defines register semantics once.
- `VmIr.Validator` rejects out-of-range registers, stray literals/targets, invalid opcode
  numbers, impossible return contracts and oversized programs **before** any DEX rewrite
  or payload sealing. Both `HighValueVmTransformer.transform` and
  `HighValueVmFourLayerCodec.serialize` call it.
- `VmIr.Interpreter` is a deterministic reference implementation of the native arithmetic,
  branch and exception semantics. It is used by property/differential tests and is not
  shipped inside the shell.
- `rewriteAsTrampoline` now emits `MOVE` instructions that copy each argument from the
  consecutive invoke registers into the high register slots expected by native `run()`.
  This fixes wrong-argument execution for methods with local registers.
- `DexStructureValidator` validates magic, header, endian tag, section offsets/sizes with
  `long` arithmetic, map bounds and bounded ULEB128 before dexlib2 parses the file.

### Engine selection

- `AutomaticVmSelector.SUPPORTED_OPCODES` is an explicit immutable set; `isSupported` is a
  lookup into it. Both the selector and tooling read the same definition.
- Every rejected method now carries a reason (`not static`, `try/catch present`,
  `unsupported opcode ...`, `framework/excluded class`, etc.).
- `Selection.validateConfiguration()` enforces caps and duplicate-rule rejection; a bad
  decision fails closed instead of silently producing a payload.
- `HighValueVmCoordinator` records every fallback with a reason and writes
  `executable/vm-coverage.json`.

### Native runtime

- Classic VM and VM4 publish immutable programs as `shared_ptr` fetched under
  `g_load_mutex`; execution happens on the stable snapshot, so no map is mutated while
  another JNI thread iterates it.
- `g_payload_present` flips to true only after GCM authentication and structural validation.
- `tamper()` clears state under the lock; `tamperLocked()` is used when the caller already
  holds it (no self-deadlock).
- `ArithmeticException` JNI class refs are deleted after `ThrowNew`.
- Bounded ULEB128 (`readUleb128(data, val, available)`) is used by `patchClass`, with
  truncation/overflow rejection and `nothrow` method-array allocation.
- The runtime guard hashes a fixed 64-byte data sentinel instead of bytes following a
  function symbol.
- Hardening watchdog has a once-guard, so repeated `dlopen` cannot stack threads.

### Cryptography and supply chain

- Java side adds ChaCha20-Poly1305, Ed25519 sign/verify, SHA-256 and an Ed25519-signed
  integrity manifest with explicit canonical serialization.
- GitHub Actions are pinned to full commit SHAs resolved from upstream tags. Secret
  scanning (gitleaks), CodeQL (build-mode none) and a SHA-256 artifact manifest are release
  gates. SBOM and VM coverage JSON are uploaded with artifacts.

## 3. Honest status

| Area | Status |
|---|---|
| Explicit IR, validator, reference interpreter, property tests | **IMPLEMENTED / VERIFIED** (JVM tests) |
| Argument-register fix in trampoline | **IMPLEMENTED** (source), runtime verification BLOCKED (no SDK/device) |
| Coverage accounting + JSON report | **IMPLEMENTED / VERIFIED** |
| Selector explicit opcode set and rejection reasons | **IMPLEMENTED / VERIFIED** |
| Native VM locks, authenticated publish, bounded ULEB128, sentinel, watchdog | **IMPLEMENTED** (source), compile/runtime BLOCKED here |
| ChaCha20-Poly1305, Ed25519, signed manifests | **IMPLEMENTED / VERIFIED** on JVM; native runtime integration NOT IMPLEMENTED |
| Hardware Keystore / StrongBox / Key Attestation / Play Integrity | **NOT IMPLEMENTED** (requires backend + device) |
| Server-authoritative licensing, revocation, token renewal | **NOT IMPLEMENTED** (architecture only in docs) |
| Android 15/16 device matrix, ASan/UBSan/HWASan runs, performance benchmarks | **BLOCKED** on this host (no SDK/NDK/device) |
| Signed build provenance | **NOT IMPLEMENTED** (needs release signing key) |
| Differential testing against a real protected APK | **BLOCKED**; JVM-level semantic equivalence is implemented |

## 4. Compatibility fallbacks and their security implications

| Fallback | Trigger | Implication |
|---|---|---|
| Normal DPT path, no VM | No eligible method | No VM protection for that method; DEX hollowing still applies. Reported in coverage. |
| Per-DEX rollback | Any transformation IOException in automatic mode | Original DEX restored; no sealed program is kept for that DEX. Reported as `compatibility_fallbacks`. A tampered payload cannot be partially installed. |
| Explicit rules fail closed | Missing rule match or conversion error in `--high-value-methods` | Protection aborts instead of shipping a half-virtualized APK. |
| VM4 cap overflow | More than 32 high-complexity candidates | Extra candidates move to classic VM, still virtualized. Never silently dropped. |
| Framework classes | `android.*`, `androidx.*`, `kotlin.*`, etc. | Never virtualized; counted as excluded, not as covered. |

## 5. Exact references

- IR: `parallax/src/main/java/com/parallax/parallax/vm/VmIr.java`
- Coverage: `.../vm/VmCoverageReport.java`, `.../dex/HighValueVmCoordinator.java`
- Selector: `.../dex/AutomaticVmSelector.java`
- Transformer: `.../dex/HighValueVmTransformer.java`
- DEX filter: `.../util/DexStructureValidator.java`
- Native: `shell/src/main/cpp/parallax_vm.cpp`, `parallax_vm4.cpp`, `parallax_hook.cpp`,
  `dex/dex_file.cpp`, `parallax_hardening.cpp`, `parallax_runtime_guard.cpp`
- CI: `.github/workflows/build.yml`, `.github/workflows/protect-p-apk.yml`
- Tests: `parallax/src/test/java/com/parallax/parallax/vm/*`, `DexParserSafetyTest.java`,
  `ModernCryptoTest.java`, `SupplyChainSourceTest.java`, `NativeHardeningSourceTest.java`
