package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Conservative zero-config selector for the two native VM tiers.
 *
 * The selector never guesses beyond the instruction/type subset that the existing
 * HighValueVmTransformer can compile. Unsupported, framework, tiny and excessively large
 * methods stay on the normal DPT path. This keeps automatic mode fail-soft while still
 * moving useful pure-integer methods away from their original Dalvik bodies.
 */
final class AutomaticVmSelector {
    static final int MAX_TOTAL_METHODS = 96;
    static final int MAX_VM4_METHODS = 32;
    static final int MIN_INSTRUCTIONS = 6;
    static final int MIN_FULL_INSTRUCTIONS = 2;
    static final int MAX_INSTRUCTIONS = 128;
    // Each native interpreter accepts at most 4096 programs; bound per-tier
    // estimated bytecode size below the 8 MiB/16 MiB native payload envelopes.
    static final int MAX_FULL_METHODS = 3000;
    static final int MAX_FULL_INSTRUCTIONS = 256;
    static final int MAX_CLASSIC_VM_BUDGET = 6 * 1024 * 1024;
    static final int MAX_VM4_BUDGET = 10 * 1024 * 1024;

    enum Tier { VM, VM4 }

    static final class Selection {
        private final List<HighValueVmTransformer.Rule> vmRules;
        private final List<HighValueVmTransformer.Rule> vm4Rules;
        private final int eligibleCount;
        private final int totalCount;
        private final AutoCriticalAnalyzer.Analysis analysis;

        Selection(List<HighValueVmTransformer.Rule> vmRules,
                  List<HighValueVmTransformer.Rule> vm4Rules,
                  int eligibleCount,
                  int totalCount,
                  AutoCriticalAnalyzer.Analysis analysis) {
            this.vmRules = vmRules;
            this.vm4Rules = vm4Rules;
            this.eligibleCount = eligibleCount;
            this.totalCount = totalCount;
            this.analysis = analysis;
        }

        List<HighValueVmTransformer.Rule> getVmRules() { return vmRules; }
        List<HighValueVmTransformer.Rule> getVm4Rules() { return vm4Rules; }
        int getEligibleCount() { return eligibleCount; }
        int getTotalCount() { return totalCount; }
        int getSelectedCount() { return vmRules.size() + vm4Rules.size(); }
        AutoCriticalAnalyzer.Analysis getAnalysis() { return analysis; }
    }

    private static final class Candidate {
        final String signature;
        final int score;
        final int instructionCount;
        final int branchCount;
        final int arithmeticCount;
        final boolean sensitiveName;
        final char valueType;
        final boolean intArray;
        AutoCriticalAnalyzer.Candidate critical;

        Candidate(String signature, int score, int instructionCount, int branchCount,
                  int arithmeticCount, boolean sensitiveName, char valueType,
                  boolean intArray) {
            this.signature = signature;
            this.score = score;
            this.instructionCount = instructionCount;
            this.branchCount = branchCount;
            this.arithmeticCount = arithmeticCount;
            this.sensitiveName = sensitiveName;
            this.valueType = valueType;
            this.intArray = intArray;
        }
    }

    private AutomaticVmSelector() {}

    static Selection select(List<File> dexFiles) throws IOException {
        return select(dexFiles, false);
    }

    static Selection select(List<File> dexFiles, boolean fullCoverage) throws IOException {
        AutoCriticalAnalyzer.Analysis analysis = AutoCriticalAnalyzer.analyze(dexFiles);
        List<Candidate> candidates = new ArrayList<>();

        for (AutoCriticalAnalyzer.Candidate critical : analysis.getCandidates()) {
            Candidate candidate = inspect(critical.getMethod(), fullCoverage);
            if (candidate != null) {
                candidate.critical = critical;
                candidates.add(candidate);
            }
        }

        // Respect criticality tiers, but prioritize the longest supported methods
        // inside each tier when native-VM capacity is limited in full-coverage mode.
        if (fullCoverage) {
            candidates.sort(Comparator
                    .comparingInt((Candidate item) -> item.critical.getConfidence().rank())
                    .thenComparing(Comparator.comparingInt((Candidate item) -> item.instructionCount).reversed())
                    .thenComparing(Comparator.comparingInt((Candidate item) -> item.score).reversed()));
        }
        List<HighValueVmTransformer.Rule> vm = new ArrayList<>();
        List<HighValueVmTransformer.Rule> vm4 = new ArrayList<>();
        int maxTotal = fullCoverage ? MAX_FULL_METHODS : MAX_TOTAL_METHODS;
        int maxVm4 = fullCoverage ? MAX_FULL_METHODS : MAX_VM4_METHODS;
        int selected = 0;
        long classicBudget = 0L;
        long vm4Budget = 0L;
        for (Candidate candidate : candidates) {
            if (selected >= maxTotal) break;
            Tier tier;
            if (candidate.intArray) {
                tier = Tier.VM; // VM4 lacks JNI array opcode support
            } else if (candidate.critical != null
                    && candidate.critical.getConfidence() == AutoCriticalAnalyzer.Confidence.HIGH
                    && candidate.valueType != 'J') {
                tier = Tier.VM4;
            } else {
                tier = candidate.valueType == 'J' ? Tier.VM
                        : classify(candidate.instructionCount, candidate.branchCount,
                        candidate.arithmeticCount, candidate.sensitiveName);
            }
            long classicCost = 256L + candidate.instructionCount * 16L;
            long vm4Cost = 256L + candidate.instructionCount * 48L;
            if (tier == Tier.VM4 && vm4.size() < maxVm4
                    && (!fullCoverage || vm4Budget + vm4Cost <= MAX_VM4_BUDGET)) {
                vm4.add(new HighValueVmTransformer.Rule(candidate.signature));
                vm4Budget += vm4Cost;
                selected++;
            } else if (!fullCoverage || classicBudget + classicCost <= MAX_CLASSIC_VM_BUDGET) {
                // VM4-eligible integer programs are also supported by classic VM.
                vm.add(new HighValueVmTransformer.Rule(candidate.signature));
                classicBudget += classicCost;
                selected++;
            }
        }
        return new Selection(Collections.unmodifiableList(vm),
                Collections.unmodifiableList(vm4), candidates.size(),
                analysis.getTotalMethods(), analysis);
    }

    static Tier classify(int instructionCount, int branchCount,
                         int arithmeticCount, boolean sensitiveName) {
        if (sensitiveName || branchCount >= 3 || arithmeticCount >= 10
                || (branchCount >= 1 && instructionCount >= 18)
                || instructionCount >= 32) {
            return Tier.VM4;
        }
        return Tier.VM;
    }

    private static Candidate inspect(Method method, boolean fullCoverage) {
        int flags = method.getAccessFlags();
        boolean instance = (flags & AccessFlags.STATIC.getValue()) == 0;
        boolean intArray = !instance && method.getParameterTypes().size() == 1
                && "[I".contentEquals(method.getParameterTypes().get(0));
        if ((flags & (AccessFlags.NATIVE.getValue() | AccessFlags.ABSTRACT.getValue())) != 0) return null;
        if ("<init>".equals(method.getName()) || "<clinit>".equals(method.getName())) return null;
        if (method.getParameterTypes().size() > (instance ? 3 : 4)) return null;

        boolean hasLong = false;
        boolean hasFloating = false;
        boolean classic = false;
        int parameterRegisters = instance ? 1 : 0;
        for (CharSequence type : method.getParameterTypes()) {
            char kind;
            if (HighValueVmTransformer.isInt32Primitive(type)
                    || (intArray && "[I".contentEquals(type))) kind = 'I';
            else if ("J".contentEquals(type)) kind = 'J';
            else if ("F".contentEquals(type)) kind = 'F';
            else if ("D".contentEquals(type)) kind = 'D';
            else return null;
            if (instance && kind != 'I') return null;
            if (kind == 'J') hasLong = true;
            if (kind == 'F' || kind == 'D') hasFloating = true;
            if (kind != 'I') classic = true;
            parameterRegisters += (kind == 'J' || kind == 'D') ? 2 : 1;
        }
        String returnType = method.getReturnType().toString();
        if (!HighValueVmTransformer.isInt32Primitive(returnType)
                && !"J".equals(returnType) && !"V".equals(returnType)
                && !"F".equals(returnType) && !"D".equals(returnType)) return null;
        if (instance && !(HighValueVmTransformer.isInt32Primitive(returnType)
                || "V".equals(returnType))) return null;
        if (intArray && !("I".equals(returnType) || "V".equals(returnType))) return null;
        if (hasLong && hasFloating) return null;
        if (!HighValueVmTransformer.isInt32Primitive(returnType) && !"V".equals(returnType)) classic = true;
        char valueType = classic ? 'J' : 'I';

        MethodImplementation impl = method.getImplementation();
        if (impl == null || !impl.getTryBlocks().isEmpty()) return null;
        int registers = impl.getRegisterCount();
        if (registers <= 0 || registers > 255 || registers < parameterRegisters) return null;

        int instructionCount = 0;
        int branchCount = 0;
        int arithmeticCount = 0;
        int maxInstructions = fullCoverage ? MAX_FULL_INSTRUCTIONS : MAX_INSTRUCTIONS;
        boolean sawArrayOperation = false;
        int arrayRegister = registers - 1;
        for (Instruction instruction : impl.getInstructions()) {
            Opcode opcode = instruction.getOpcode();
            if (intArray && (opcode == Opcode.ARRAY_LENGTH || opcode == Opcode.AGET
                    || opcode == Opcode.APUT)) {
                if (opcode == Opcode.ARRAY_LENGTH) {
                    TwoRegisterInstruction pair = (TwoRegisterInstruction) instruction;
                    if (pair.getRegisterB() != arrayRegister
                            || pair.getRegisterA() == arrayRegister) return null;
                } else {
                    ThreeRegisterInstruction triple = (ThreeRegisterInstruction) instruction;
                    if (triple.getRegisterB() != arrayRegister
                            || triple.getRegisterA() == arrayRegister
                            || triple.getRegisterC() == arrayRegister) return null;
                }
                sawArrayOperation = true;
            } else if (intArray && (opcode == Opcode.MOVE_OBJECT
                    || opcode == Opcode.MOVE_OBJECT_FROM16
                    || opcode == Opcode.MOVE_OBJECT_16)) return null;
            else if (intArray && opcode == Opcode.CONST_4
                    && ((OneRegisterInstruction)instruction).getRegisterA() == arrayRegister)
                    return null;
            else if (!isSupported(opcode)) return null;
            if ((opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH)
                    && registers == 255) return null;
            instructionCount++;
            if (isBranch(opcode)) branchCount++;
            if (isArithmetic(opcode)) arithmeticCount++;
            if (instructionCount > maxInstructions) return null;
        }
        if (instructionCount < (fullCoverage ? MIN_FULL_INSTRUCTIONS : MIN_INSTRUCTIONS)) return null;
        if (intArray && !sawArrayOperation) return null;

        String signature = signatureOf(method);
        boolean sensitive = hasSensitiveName(method);
        int score = instructionCount + branchCount * 8 + arithmeticCount * 2 + (sensitive ? 24 : 0);
        return new Candidate(signature, score, instructionCount, branchCount,
                arithmeticCount, sensitive, valueType, intArray);
    }

    private static boolean hasSensitiveName(Method method) {
        String text = (method.getDefiningClass() + "/" + method.getName()).toLowerCase(Locale.US);
        String[] hints = {
                "auth", "verify", "valid", "license", "licence", "token", "secret",
                "sign", "signature", "hash", "crypt", "cipher", "key", "security",
                "check", "guard", "access", "permission", "integrity"
        };
        for (String hint : hints) if (text.contains(hint)) return true;
        return false;
    }

    private static boolean isFrameworkClass(String type) {
        String[] prefixes = {
                "Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lsun/",
                "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Lokhttp3/", "Lokio/",
                "Lorg/apache/", "Lorg/json/", "Lorg/intellij/"
        };
        for (String prefix : prefixes) if (type.startsWith(prefix)) return true;
        return false;
    }

    private static String signatureOf(Method method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence type : method.getParameterTypes()) out.append(type);
        return out.append(')').append(method.getReturnType()).toString();
    }

    static boolean isBranch(Opcode op) {
        switch (op) {
            case GOTO: case GOTO_16: case GOTO_32:
            case PACKED_SWITCH: case SPARSE_SWITCH:
            case IF_EQZ: case IF_NEZ: case IF_LTZ: case IF_GEZ: case IF_GTZ: case IF_LEZ:
            case IF_EQ: case IF_NE: case IF_LT: case IF_GE: case IF_GT: case IF_LE:
                return true;
            default:
                return false;
        }
    }

    static boolean isArithmetic(Opcode op) {
        switch (op) {
            case NEG_INT: case NOT_INT:
            case ADD_INT: case SUB_INT: case MUL_INT: case DIV_INT: case REM_INT:
            case AND_INT: case OR_INT: case XOR_INT: case SHL_INT: case SHR_INT: case USHR_INT:
            case ADD_INT_2ADDR: case SUB_INT_2ADDR: case MUL_INT_2ADDR: case DIV_INT_2ADDR:
            case REM_INT_2ADDR: case AND_INT_2ADDR: case OR_INT_2ADDR: case XOR_INT_2ADDR:
            case SHL_INT_2ADDR: case SHR_INT_2ADDR: case USHR_INT_2ADDR:
            case ADD_INT_LIT8: case ADD_INT_LIT16: case RSUB_INT: case RSUB_INT_LIT8:
            case MUL_INT_LIT8: case MUL_INT_LIT16: case DIV_INT_LIT8: case DIV_INT_LIT16:
            case REM_INT_LIT8: case REM_INT_LIT16: case AND_INT_LIT8: case AND_INT_LIT16:
            case OR_INT_LIT8: case OR_INT_LIT16: case XOR_INT_LIT8: case XOR_INT_LIT16:
            case SHL_INT_LIT8: case SHR_INT_LIT8: case USHR_INT_LIT8:
            case NEG_LONG: case NOT_LONG: case CMP_LONG:
            case ADD_LONG: case SUB_LONG: case MUL_LONG: case DIV_LONG: case REM_LONG:
            case AND_LONG: case OR_LONG: case XOR_LONG: case SHL_LONG: case SHR_LONG: case USHR_LONG:
            case ADD_LONG_2ADDR: case SUB_LONG_2ADDR: case MUL_LONG_2ADDR: case DIV_LONG_2ADDR:
            case REM_LONG_2ADDR: case AND_LONG_2ADDR: case OR_LONG_2ADDR: case XOR_LONG_2ADDR:
            case SHL_LONG_2ADDR: case SHR_LONG_2ADDR: case USHR_LONG_2ADDR:
            case INT_TO_LONG: case LONG_TO_INT:
                return true;
            default:
                return false;
        }
    }

    private static boolean isSupported(Opcode op) {
        switch (op) {
            case NOP:
            case PACKED_SWITCH: case SPARSE_SWITCH:
            case PACKED_SWITCH_PAYLOAD: case SPARSE_SWITCH_PAYLOAD:
            case CONST_4: case CONST_16: case CONST: case CONST_HIGH16:
            case CONST_WIDE_16: case CONST_WIDE_32: case CONST_WIDE: case CONST_WIDE_HIGH16:
            case MOVE: case MOVE_FROM16: case MOVE_16:
            case MOVE_WIDE: case MOVE_WIDE_FROM16: case MOVE_WIDE_16:
            case NEG_INT: case NOT_INT: case INT_TO_BYTE: case INT_TO_CHAR: case INT_TO_SHORT:
            case NEG_LONG: case NOT_LONG: case INT_TO_LONG: case LONG_TO_INT: case CMP_LONG:
            case ADD_LONG: case SUB_LONG: case MUL_LONG: case DIV_LONG: case REM_LONG:
            case AND_LONG: case OR_LONG: case XOR_LONG: case SHL_LONG: case SHR_LONG: case USHR_LONG:
            case ADD_LONG_2ADDR: case SUB_LONG_2ADDR: case MUL_LONG_2ADDR: case DIV_LONG_2ADDR:
            case REM_LONG_2ADDR: case AND_LONG_2ADDR: case OR_LONG_2ADDR: case XOR_LONG_2ADDR:
            case SHL_LONG_2ADDR: case SHR_LONG_2ADDR: case USHR_LONG_2ADDR:
            case ADD_INT: case SUB_INT: case MUL_INT: case DIV_INT: case REM_INT:
            case AND_INT: case OR_INT: case XOR_INT: case SHL_INT: case SHR_INT: case USHR_INT:
            case ADD_INT_2ADDR: case SUB_INT_2ADDR: case MUL_INT_2ADDR: case DIV_INT_2ADDR:
            case REM_INT_2ADDR: case AND_INT_2ADDR: case OR_INT_2ADDR: case XOR_INT_2ADDR:
            case SHL_INT_2ADDR: case SHR_INT_2ADDR: case USHR_INT_2ADDR:
            case ADD_INT_LIT8: case ADD_INT_LIT16: case RSUB_INT: case RSUB_INT_LIT8:
            case MUL_INT_LIT8: case MUL_INT_LIT16: case DIV_INT_LIT8: case DIV_INT_LIT16:
            case REM_INT_LIT8: case REM_INT_LIT16: case AND_INT_LIT8: case AND_INT_LIT16:
            case OR_INT_LIT8: case OR_INT_LIT16: case XOR_INT_LIT8: case XOR_INT_LIT16:
            case SHL_INT_LIT8: case SHR_INT_LIT8: case USHR_INT_LIT8:
            case ADD_FLOAT: case SUB_FLOAT: case MUL_FLOAT: case DIV_FLOAT: case REM_FLOAT:
            case ADD_FLOAT_2ADDR: case SUB_FLOAT_2ADDR: case MUL_FLOAT_2ADDR:
            case DIV_FLOAT_2ADDR: case REM_FLOAT_2ADDR:
            case NEG_FLOAT: case CMPL_FLOAT: case CMPG_FLOAT:
            case INT_TO_FLOAT: case LONG_TO_FLOAT: case FLOAT_TO_INT: case FLOAT_TO_LONG:
            case FLOAT_TO_DOUBLE:
            case ADD_DOUBLE: case SUB_DOUBLE: case MUL_DOUBLE: case DIV_DOUBLE: case REM_DOUBLE:
            case ADD_DOUBLE_2ADDR: case SUB_DOUBLE_2ADDR: case MUL_DOUBLE_2ADDR:
            case DIV_DOUBLE_2ADDR: case REM_DOUBLE_2ADDR:
            case NEG_DOUBLE: case CMPL_DOUBLE: case CMPG_DOUBLE:
            case INT_TO_DOUBLE: case LONG_TO_DOUBLE: case DOUBLE_TO_INT: case DOUBLE_TO_LONG:
            case DOUBLE_TO_FLOAT:
            case GOTO: case GOTO_16: case GOTO_32:
            case IF_EQZ: case IF_NEZ: case IF_LTZ: case IF_GEZ: case IF_GTZ: case IF_LEZ:
            case IF_EQ: case IF_NE: case IF_LT: case IF_GE: case IF_GT: case IF_LE:
            case RETURN: case RETURN_WIDE: case RETURN_VOID:
                return true;
            default:
                return false;
        }
    }
}
