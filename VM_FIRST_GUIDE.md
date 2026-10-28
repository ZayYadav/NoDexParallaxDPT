# VM-first original DEX removal: bytecode-audited mode

This branch starts from `hard/ultra-seal-v2` and adds a **fail-closed coverage gate**.
It does not promise that 70–80% of an arbitrary APK can be compiled: the current
native VM supports a conservative subset of static, primitive-method Dalvik opcodes.
Unsupported methods remain on the DPT path, where runtime restoration can be observed.

## Usage

```sh
java -jar parallax.jar -f input.apk --one-way --strict-auto --min-vm-code-percent 75
```

The build **fails** unless at least 75% of the original Dalvik *instruction bytes*
were converted and their rewritten DEX methods verified as small dispatch stubs.
If your APK has many unsupported methods the gate is expected to fail rather than
make a misleading security promise. Start with `--min-vm-code-percent 10` for
an honest baseline, then increase only after validating functionality.

To specifically guarantee that your highest-value supported methods leave DEX:

```sh
java -jar parallax.jar -f input.apk --one-way --high-value-methods critical.rules
```

An explicit critical rule that cannot compile is rejected; it does **not** fall back
to normal DPT method restoration. Syntax example for `critical.rules`:

```
Lcom/example/Security;->calculate(II)I
```

Check `<output.apk>.security.json`:

- `method_coverage.original_dalvik_instruction_bytes`
- `method_coverage.vm_converted_original_instruction_bytes`
- `method_coverage.vm_original_instruction_byte_percent`
- `method_coverage.vm_minimum_instruction_byte_percent`
- `audit.vm-dex-original-body-removal` (verified dispatch-stub count)

Compatibility-v3 also uses linker-defined native .bitcode section addresses rather
than opening the .so on disk (Android can load it from the APK), wipes the
temporary plaintext method copy, avoids guessing DEX identity from size alone,
and never modifies third-party dynamic DEX buffers. Full compatibility still
needs device/OEM testing: ART hooks are private Android implementation details.

The audit counts original Dalvik instruction bytes of methods with a code body.
It is *not* the APK size saved or the proportion of all original app logic that
cannot be reconstructed. Reversing native VM interpreter and VM programs remains
possible for a sufficiently capable attacker. Store irrecoverable secrets and
authorization decisions on a trusted backend.

Tests: `./gradlew :parallax:test`. The Android integration build workflows
also run on pushes to `hard/**` branches.


## Native VM max-coverage v4

Full one-way mode now includes verifier-safe **instance integer/void methods** that
never access the object receiver (they use only the primitive Dalvik opcode set).
The receiver is represented by an unused integer placeholder inside the VM.
This does **not** make arbitrary instance/object methods eligible: fields, object
references, allocations, calls, arrays, monitors and try/catch still need an
expanded compiler/interpreter and remain outside this conservative subset.

Full-coverage selection also considers methods with 2+ instructions and can
route up to 3000 methods, with separate conservative payload size budgets for
native VM and VM4. Converted method bodies are replaced with tiny DEX stubs;
the native VM program, not the original Dalvik method, executes at runtime.
Coverage remains measurable via the security report, and using a minimum
percentage makes the build fail if conversion is insufficient. No local
obfuscator can guarantee that an expert cannot reconstruct equivalent logic.

## VM narrow-primitive coverage (v5)

Supported Z/B/S/C parameter/return signatures now use the native jint bridge
for eligible pure-integer methods. Return normalization occurs in a small Dalvik
trampoline; the original method body is removed, not restored. Unsupported
object methods, invokes, arrays, monitors and exception handlers remain on the
DPT path for compatibility. VM-converted logic is not unrecoverable: trained
analysts can still reverse engineer equivalent behavior from the native VM.

## Bounded numeric switch VM lowering

Packed-switch and sparse-switch tables up to 64 cases now lower into native
VM const/compare/branch operations. The original switch payload table is
not kept as a Dalvik instruction body for successfully virtualized methods.
Malformed payloads or targets cause a rejected conversion; no speculative
in-memory DEX restoration is added. Native and device tests still required.

## NMMP-inspired primitive-array VM integration

Built independently from the NMMP architectural idea of JNI symbol resolution.
Auto-eligible static methods with exactly one `int[]` parameter, an `int` or
`void` return, and verifier-safe numeric instructions may now run
`array-length`, `aget` and `aput` through the sealed classic native VM. The
original method body is replaced by a tiny JNI trampoline and is never
reassembled into Dalvik at runtime. JNI reads/writes maintain Java null and
bounds exceptions. Object arrays, array aliases, mixed signatures, virtual
invokes, exceptions, and general field resolution remain unsupported.

The GPLv3 NMMP converter source was not copied. See the upstream Apache-2.0
nmmvm directory for its separate license if reusing its implementation.
