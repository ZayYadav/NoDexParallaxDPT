# VM method coverage report format

`executable/vm-coverage.json` is written on every protection run that reaches the VM
coordinator. It is also uploaded by CI.

## Fields

| Field | Meaning |
|---|---|
| `total_methods` | All methods seen in scanned DEX files |
| `eligible_methods` | Methods passing every static eligibility check |
| `selected_vm` / `selected_vm4` | Methods chosen for classic VM / four-layer VM |
| `transformed_vm` / `transformed_vm4` | Methods whose DEX body was actually replaced **and** whose program was sealed |
| `transformed_total` | `transformed_vm + transformed_vm4` (the only coverage numerator) |
| `eligible_coverage` | `transformed_total / eligible_methods` |
| `excluded_framework` | Framework/library classes never considered |
| `excluded_by_rules` | Explicit-rule inputs that did not match a convertible method |
| `transformation_failures` | Selected methods that failed transformation |
| `compatibility_fallbacks` | Per-DEX rollbacks to normal DPT |
| `unsupported_reasons` | Counts by rejection reason |
| `unsupported_methods` | Sample of rejected signatures with reasons (capped at 4096) |
| `fallback_details` | Human-readable fallback records |
| `equivalence_passed` / `equivalence_failed` | Differential-test outcomes when supplied by tooling |
| `per_class` / `per_package` | `total`, `eligible`, `transformed` per owner |

Unsupported, excluded and failed methods are never reported as protected. Empty
`equivalence_*` arrays mean no differential results were supplied for this run; CI JVM
tests exercise the reference interpreter separately.

## Supported subset

Static `int`/`void` methods with up to four `int` parameters, no try/catch, 6–128
instructions, register count 1–255. Opcodes are defined once in
`AutomaticVmSelector.SUPPORTED_OPCODES` and mirrored by `VmIr.Op`. Reference/object/array
semantics are outside the subset and are rejected, not guessed.

## Verification performed here

- 75 JVM tests pass, including `VmIrTest` (strict validation + 500 randomized
  semantic-equivalence iterations), `VmCoverageReportTest`, `DexParserSafetyTest`
  (2000 seeded mutation iterations), `ModernCryptoTest` and source-invariant tests.
- Real protected-APK differential execution is **BLOCKED** on this host (no Android SDK,
  NDK or device).
