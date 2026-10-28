package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.Opcode;

import java.io.File;
import java.io.IOException;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Fail-closed *original bytecode* audit for native VM routing.
 *
 * A high method-count percentage does not prove that original Dalvik code has gone away.
 * This snapshots original instruction sizes before DEX mutation, verifies rewritten
 * class-method stubs against the actual sealed program IDs, and enforces a byte-based gate.
 * It does not claim immunity from native-VM reverse engineering or in-process inspection.
 */
final class VmBytecodeAudit {
    private static final String BRIDGE_CLASS = "LParallax/Enc/CrackWarTeamMC;";
    private final Map<String, Long> originalBytesBySignature = new HashMap<>();
    private long totalBytes;

    static final class Result {
        final long originalBytes;
        final long convertedBytes;
        final int convertedMethods;

        Result(long originalBytes, long convertedBytes, int convertedMethods) {
            this.originalBytes = originalBytes;
            this.convertedBytes = convertedBytes;
            this.convertedMethods = convertedMethods;
        }

        double percent() {
            return originalBytes == 0 ? 0.0 : convertedBytes * 100.0 / originalBytes;
        }
    }

    private VmBytecodeAudit() {}

    static VmBytecodeAudit capture(List<File> dexFiles) throws IOException {
        VmBytecodeAudit snapshot = new VmBytecodeAudit();
        for (File file : dexFiles) {
            DexBackedDexFile dex = DexFileFactory.loadDexFile(file, Opcodes.getDefault());
            for (ClassDef def : dex.getClasses()) {
                for (Method method : def.getMethods()) {
                    MethodImplementation body = method.getImplementation();
                    if (body == null) continue;
                    long bytes = 0;
                    for (Instruction insn : body.getInstructions()) {
                        bytes += (long) insn.getCodeUnits() * 2;
                    }
                    if (bytes == 0) continue;
                    String signature = signatureOf(method);
                    // Duplicate declarations in different DEXes make signature-to-program
                    // verification ambiguous. Refuse to report misleading coverage.
                    if (snapshot.originalBytesBySignature.putIfAbsent(signature, bytes) != null) {
                        throw new IOException("Ambiguous duplicated original method: " + signature);
                    }
                    snapshot.totalBytes += bytes;
                }
            }
        }
        return snapshot;
    }

    Result verifyRewritten(List<File> rewrittenDexFiles,
                           Collection<HighValueVmTransformer.Program> programs,
                           int minimumPercent) throws IOException {
        if (minimumPercent < 0 || minimumPercent > 100) {
            throw new IOException("Invalid VM byte coverage target: " + minimumPercent);
        }
        Map<String, Integer> convertedIds = new HashMap<>();
        long convertedBytes = 0;
        for (HighValueVmTransformer.Program program : programs) {
            String signature = program.getSignature();
            Long bytes = originalBytesBySignature.get(signature);
            if (bytes == null) {
                throw new IOException("VM program has no executable original method: " + signature);
            }
            if (convertedIds.putIfAbsent(signature, program.id) != null) {
                throw new IOException("Multiple VM programs for original method: " + signature);
            }
            convertedBytes += bytes;
        }

        Set<String> verified = new HashSet<>();
        for (File file : rewrittenDexFiles) {
            DexBackedDexFile dex = DexFileFactory.loadDexFile(file, Opcodes.getDefault());
            for (ClassDef def : dex.getClasses()) {
                for (Method method : def.getMethods()) {
                    String signature = signatureOf(method);
                    Integer programId = convertedIds.get(signature);
                    if (programId == null) continue;
                    if (!isVmDispatchStub(method, programId)) {
                        throw new IOException("Original DEX body not proven removed: " + signature);
                    }
                    if (!verified.add(signature)) {
                        throw new IOException("Duplicate rewritten VM method: " + signature);
                    }
                }
            }
        }
        if (verified.size() != convertedIds.size()) {
            Set<String> missing = new HashSet<>(convertedIds.keySet());
            missing.removeAll(verified);
            throw new IOException("Converted VM method stub missing: " + missing);
        }
        Result result = new Result(totalBytes, convertedBytes, verified.size());
        if (minimumPercent > 0
                && (totalBytes == 0 || convertedBytes * 100L < totalBytes * minimumPercent)) {
            throw new IOException(String.format(java.util.Locale.US,
                    "VM original Dalvik bytecode coverage %.2f%% is below required %d%%"
                            + " (%d/%d bytes); unsupported methods remain DPT-protected",
                    result.percent(), minimumPercent, convertedBytes, totalBytes));
        }
        return result;
    }

    private static boolean isVmDispatchStub(Method method, int expectedId) {
        MethodImplementation body = method.getImplementation();
        if (body == null || !body.getTryBlocks().isEmpty()) return false;
        boolean correctId = false;
        boolean callsBridge = false;
        int instructionCount = 0;
        for (Instruction instruction : body.getInstructions()) {
            instructionCount++;
            if (instruction.getOpcode() == Opcode.CONST
                    && instruction instanceof NarrowLiteralInstruction
                    && ((NarrowLiteralInstruction) instruction).getNarrowLiteral() == expectedId) {
                correctId = true;
            }
            if (instruction.getOpcode() == Opcode.INVOKE_STATIC_RANGE
                    && instruction instanceof ReferenceInstruction) {
                Object reference = ((ReferenceInstruction) instruction).getReference();
                if (reference instanceof MethodReference) {
                    MethodReference target = (MethodReference) reference;
                    if (BRIDGE_CLASS.equals(target.getDefiningClass())
                            && target.getName().startsWith("hv")) {
                        callsBridge = true;
                    }
                }
            }
            // VM trampolines are small. A substantial method body must not be accepted
            // just because it contains a plausible bridge invocation somewhere inside.
            if (instructionCount > 45) return false;
        }
        return correctId && callsBridge;
    }

    private static String signatureOf(Method method) {
        StringBuilder signature = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence param : method.getParameterTypes()) signature.append(param);
        return signature.append(')').append(method.getReturnType()).toString();
    }
}
