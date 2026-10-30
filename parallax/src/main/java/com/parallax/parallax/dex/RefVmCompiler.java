package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference;
import com.parallax.parallax.util.LogUtils;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stage-3 compiler: moves whole methods (including instance methods, references, fields,
 * arrays and calls) into the native reference VM.
 *
 * The generated trampoline passes a boxed {@code Object[]} to
 * {@code Parallax.Enc.CrackWarTeamMC.hvu(int, Object[])}. No original Dalvik instruction of
 * the selected method survives anywhere in the APK.
 */
public final class RefVmCompiler {
    public static final int REF_VM_ID_BASE = 0x20000001;
    public static final int MAX_PROGRAMS = 4096;
    public static final int MAX_INSTRUCTIONS = 512;
    public static final int MAX_PARAMETERS = 16;

    public static final class Result {
        private final List<RefVmProgram> programs;
        private final int nextId;
        Result(List<RefVmProgram> programs, int nextId) {
            this.programs = programs;
            this.nextId = nextId;
        }
        public List<RefVmProgram> getPrograms() { return programs; }
        public int getNextId() { return nextId; }
    }

    private static final class Candidate {
        final Method method;
        final int score;
        Candidate(Method method, int score) {
            this.method = method;
            this.score = score;
        }
    }

    /** Chooses VM-safe methods up to the program budget. Never throws for one bad method. */
    public static List<Method> select(DexBackedDexFile dex, int remaining) {
        return select(dex, remaining, java.util.Collections.emptySet());
    }

    /** Same as {@link #select(DexBackedDexFile, int)} but skips already-virtualized signatures. */
    public static List<Method> select(DexBackedDexFile dex, int remaining,
                                      java.util.Collection<String> excludeSignatures) {
        List<Candidate> candidates = new ArrayList<>();
        for (ClassDef classDef : dex.getClasses()) {
            if ((classDef.getAccessFlags() & AccessFlags.INTERFACE.getValue()) != 0) continue;
            for (Method method : classDef.getMethods()) {
                if (remaining <= 0) break;
                if (!eligible(method)) continue;
                if (excludeSignatures != null && !excludeSignatures.isEmpty()
                        && excludeSignatures.contains(signatureOf(method))) continue;
                int instructions = 0;
                for (Instruction ignored : method.getImplementation().getInstructions()) instructions++;
                int branches = 0;
                for (Instruction instruction : method.getImplementation().getInstructions()) {
                    Opcode opcode = instruction.getOpcode();
                    if (opcode == Opcode.GOTO || opcode == Opcode.GOTO_16
                            || opcode == Opcode.GOTO_32
                            || (opcode.ordinal() >= Opcode.IF_EQZ.ordinal()
                            && opcode.ordinal() <= Opcode.IF_LE.ordinal())) branches++;
                }
                int score = instructions + branches * 8;
                if (hasSensitiveName(method)) score += 32;
                candidates.add(new Candidate(method, score));
                remaining--;
            }
            if (remaining <= 0) break;
        }
        candidates.sort(Comparator.comparingInt((Candidate c) -> c.score).reversed());
        List<Method> out = new ArrayList<>(candidates.size());
        for (Candidate candidate : candidates) out.add(candidate.method);
        return out;
    }

    /** Writes a rewritten DEX with selected bodies replaced by hvu trampolines. */
    public static Result transform(File inputDex, File outputDex, List<Method> selected,
                                   int firstId, String bridgeClassSig) throws IOException {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(inputDex, Opcodes.getDefault());
        List<ClassDef> rewrittenClasses = new ArrayList<>();
        List<RefVmProgram> programs = new ArrayList<>();
        int nextId = firstId;

        for (ClassDef classDef : dex.getClasses()) {
            List<Method> methods = new ArrayList<>();
            for (Method method : classDef.getMethods()) {
                if (!contains(selected, method)) {
                    methods.add(method);
                    continue;
                }
                RefVmProgram program;
                try {
                    program = compile(nextId, method);
                } catch (IOException unsupported) {
                    methods.add(method);
                    continue;
                }
                methods.add(rewriteAsTrampoline(method, nextId, bridgeClassSig));
                programs.add(program);
                LogUtils.info("Reference VM: moved %s -> native id=%d", program.signature, nextId);
                nextId++;
            }
            rewrittenClasses.add(new ImmutableClassDef(
                    classDef.getType(), classDef.getAccessFlags(), classDef.getSuperclass(),
                    classDef.getInterfaces(), classDef.getSourceFile(), classDef.getAnnotations(),
                    classDef.getFields(), methods));
        }

        DexFileFactory.writeDexFile(outputDex.getAbsolutePath(),
                new ImmutableDexFile(dex.getOpcodes(), rewrittenClasses));
        return new Result(programs, nextId);
    }

    private static boolean contains(List<Method> methods, Method method) {
        for (Method candidate : methods) {
            if (candidate.getDefiningClass().equals(method.getDefiningClass())
                    && candidate.getName().equals(method.getName())
                    && candidate.getReturnType().equals(method.getReturnType())
                    && candidate.getParameterTypes().equals(method.getParameterTypes())) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasSensitiveName(Method method) {
        String name = method.getName().toLowerCase(java.util.Locale.US);
        return name.contains("licen") || name.contains("auth") || name.contains("login")
                || name.contains("token") || name.contains("sign") || name.contains("encrypt")
                || name.contains("decrypt") || name.contains("check") || name.contains("verify")
                || name.contains("native") || name.contains("root") || name.contains("dump");
    }

    public static boolean eligible(Method method) {
        int flags = method.getAccessFlags();
        if ((flags & (AccessFlags.NATIVE.getValue() | AccessFlags.ABSTRACT.getValue())) != 0) return false;
        if ("<init>".equals(method.getName()) || "<clinit>".equals(method.getName())) return false;
        if (method.getParameterTypes().size() > MAX_PARAMETERS) return false;
        MethodImplementation impl = method.getImplementation();
        if (impl == null || !impl.getTryBlocks().isEmpty()) return false;
        int registers = impl.getRegisterCount();
        if (registers <= 0 || registers > RefVmProgram.MAX_REGISTERS) return false;

        int parameterRegisters = 0;
        for (CharSequence type : method.getParameterTypes()) {
            String value = type.toString();
            if (!supportedType(value)) return false;
            parameterRegisters += ("J".equals(value) || "D".equals(value)) ? 2 : 1;
        }
        if (parameterRegisters + ((flags & AccessFlags.STATIC.getValue()) == 0 ? 1 : 0)
                > RefVmProgram.MAX_REGISTERS) return false;
        if (!supportedType(method.getReturnType().toString())) return false;

        int count = 0;
        for (Instruction instruction : impl.getInstructions()) {
            if (!supported(instruction)) return false;
            if (++count > MAX_INSTRUCTIONS) return false;
        }
        return count > 0;
    }

    private static boolean supportedType(String type) {
        return type != null && !type.isEmpty();
    }

    private static boolean supported(Instruction instruction) {
        switch (instruction.getOpcode()) {
            case NOP:
            case MOVE: case MOVE_FROM16: case MOVE_16:
            case MOVE_WIDE: case MOVE_WIDE_FROM16: case MOVE_WIDE_16:
            case MOVE_OBJECT: case MOVE_OBJECT_FROM16: case MOVE_OBJECT_16:
            case MOVE_RESULT: case MOVE_RESULT_WIDE: case MOVE_RESULT_OBJECT:
            case RETURN_VOID: case RETURN: case RETURN_WIDE: case RETURN_OBJECT:
            case CONST_4: case CONST_16: case CONST: case CONST_HIGH16:
            case CONST_WIDE_16: case CONST_WIDE_32: case CONST_WIDE: case CONST_WIDE_HIGH16:
            case CONST_STRING: case CONST_STRING_JUMBO: case CONST_CLASS:
            case MONITOR_ENTER: case MONITOR_EXIT: case THROW:
            case NEG_INT: case NOT_INT: case INT_TO_BYTE: case INT_TO_CHAR: case INT_TO_SHORT:
            case ADD_INT: case SUB_INT: case MUL_INT: case DIV_INT: case REM_INT:
            case AND_INT: case OR_INT: case XOR_INT: case SHL_INT: case SHR_INT: case USHR_INT:
            case ADD_INT_2ADDR: case SUB_INT_2ADDR: case MUL_INT_2ADDR: case DIV_INT_2ADDR:
            case REM_INT_2ADDR: case AND_INT_2ADDR: case OR_INT_2ADDR: case XOR_INT_2ADDR:
            case SHL_INT_2ADDR: case SHR_INT_2ADDR: case USHR_INT_2ADDR:
            case ADD_INT_LIT16: case ADD_INT_LIT8: case RSUB_INT: case RSUB_INT_LIT8:
            case MUL_INT_LIT16: case MUL_INT_LIT8: case DIV_INT_LIT16: case DIV_INT_LIT8:
            case REM_INT_LIT16: case REM_INT_LIT8: case AND_INT_LIT16: case AND_INT_LIT8:
            case OR_INT_LIT16: case OR_INT_LIT8: case XOR_INT_LIT16: case XOR_INT_LIT8:
            case SHL_INT_LIT8: case SHR_INT_LIT8: case USHR_INT_LIT8:
            case NEG_LONG: case NOT_LONG: case ADD_LONG: case SUB_LONG: case MUL_LONG:
            case DIV_LONG: case REM_LONG: case AND_LONG: case OR_LONG: case XOR_LONG:
            case SHL_LONG: case SHR_LONG: case USHR_LONG: case CMP_LONG:
            case ADD_LONG_2ADDR: case SUB_LONG_2ADDR: case MUL_LONG_2ADDR: case DIV_LONG_2ADDR:
            case REM_LONG_2ADDR: case AND_LONG_2ADDR: case OR_LONG_2ADDR: case XOR_LONG_2ADDR:
            case SHL_LONG_2ADDR: case SHR_LONG_2ADDR: case USHR_LONG_2ADDR:
            case INT_TO_LONG: case LONG_TO_INT:
            case NEG_FLOAT: case ADD_FLOAT: case SUB_FLOAT: case MUL_FLOAT: case DIV_FLOAT:
            case REM_FLOAT: case CMPL_FLOAT: case CMPG_FLOAT:
            case ADD_FLOAT_2ADDR: case SUB_FLOAT_2ADDR: case MUL_FLOAT_2ADDR:
            case DIV_FLOAT_2ADDR: case REM_FLOAT_2ADDR:
            case INT_TO_FLOAT: case LONG_TO_FLOAT: case FLOAT_TO_INT: case FLOAT_TO_LONG:
            case FLOAT_TO_DOUBLE:
            case NEG_DOUBLE: case ADD_DOUBLE: case SUB_DOUBLE: case MUL_DOUBLE: case DIV_DOUBLE:
            case REM_DOUBLE: case CMPL_DOUBLE: case CMPG_DOUBLE:
            case ADD_DOUBLE_2ADDR: case SUB_DOUBLE_2ADDR: case MUL_DOUBLE_2ADDR:
            case DIV_DOUBLE_2ADDR: case REM_DOUBLE_2ADDR:
            case INT_TO_DOUBLE: case LONG_TO_DOUBLE: case DOUBLE_TO_INT: case DOUBLE_TO_LONG:
            case DOUBLE_TO_FLOAT:
            case GOTO: case GOTO_16: case GOTO_32:
            case IF_EQZ: case IF_NEZ: case IF_LTZ: case IF_GEZ: case IF_GTZ: case IF_LEZ:
            case IF_EQ: case IF_NE: case IF_LT: case IF_GE: case IF_GT: case IF_LE:
            case CHECK_CAST: case INSTANCE_OF: case NEW_INSTANCE:
            case NEW_ARRAY: case ARRAY_LENGTH:
            case AGET: case AGET_WIDE: case AGET_OBJECT: case AGET_BOOLEAN: case AGET_BYTE:
            case AGET_CHAR: case AGET_SHORT:
            case APUT: case APUT_WIDE: case APUT_OBJECT: case APUT_BOOLEAN: case APUT_BYTE:
            case APUT_CHAR: case APUT_SHORT:
            case IGET: case IGET_WIDE: case IGET_OBJECT: case IGET_BOOLEAN: case IGET_BYTE:
            case IGET_CHAR: case IGET_SHORT:
            case IPUT: case IPUT_WIDE: case IPUT_OBJECT: case IPUT_BOOLEAN: case IPUT_BYTE:
            case IPUT_CHAR: case IPUT_SHORT:
            case SGET: case SGET_WIDE: case SGET_OBJECT: case SGET_BOOLEAN: case SGET_BYTE:
            case SGET_CHAR: case SGET_SHORT:
            case SPUT: case SPUT_WIDE: case SPUT_OBJECT: case SPUT_BOOLEAN: case SPUT_BYTE:
            case SPUT_CHAR: case SPUT_SHORT:
            case INVOKE_STATIC: case INVOKE_DIRECT: case INVOKE_VIRTUAL: case INVOKE_SUPER:
            case INVOKE_INTERFACE:
            case INVOKE_STATIC_RANGE: case INVOKE_DIRECT_RANGE: case INVOKE_VIRTUAL_RANGE:
            case INVOKE_SUPER_RANGE: case INVOKE_INTERFACE_RANGE:
                return true;
            default:
                return false;
        }
    }

    public static RefVmProgram compile(int methodId, Method method) throws IOException {
        String signature = signatureOf(method);
        if (!eligible(method)) throw unsupported(signature, "instruction set not covered");

        MethodImplementation impl = method.getImplementation();
        int registerCount = impl.getRegisterCount();
        boolean isStatic = (method.getAccessFlags() & AccessFlags.STATIC.getValue()) != 0;
        boolean instance = !isStatic;

        List<String> paramTypes = new ArrayList<>();
        List<Integer> paramKinds = new ArrayList<>();
        int parameterRegisters = 0;
        for (CharSequence type : method.getParameterTypes()) {
            String value = type.toString();
            paramTypes.add(value);
            int kind = RefVmProgram.kindOf(value);
            paramKinds.add(kind);
            parameterRegisters += (kind == RefVmProgram.K_LONG || kind == RefVmProgram.K_DOUBLE) ? 2 : 1;
        }
        if (instance) parameterRegisters += 1;
        if (parameterRegisters > registerCount) {
            throw unsupported(signature, "parameter registers exceed frame");
        }

        int returnType = RefVmProgram.returnTypeOf(method.getReturnType().toString());
        List<Instruction> insns = new ArrayList<>();
        Map<Integer, Integer> addressToIndex = new LinkedHashMap<>();
        int address = 0;
        for (Instruction instruction : impl.getInstructions()) {
            addressToIndex.put(address, insns.size());
            insns.add(instruction);
            address += instruction.getCodeUnits();
        }

        RefVmProgram.Pools pools = new RefVmProgram.Pools();
        List<RefVmProgram.Op> ops = new ArrayList<>(insns.size());
        address = 0;
        for (Instruction instruction : insns) {
            RefVmProgram.Op op = translate(signature, instruction, address, addressToIndex, pools);
            if (op == null) throw unsupported(signature, "unsupported opcode " + instruction.getOpcode());
            ops.add(op);
            address += instruction.getCodeUnits();
        }
        if (ops.isEmpty()) throw unsupported(signature, "empty program");
        if (pools.strings.size() > 65535 || pools.types.size() > 65535
                || pools.fields.size() > 65535 || pools.methods.size() > 65535) {
            throw unsupported(signature, "constant pool overflow");
        }

        int[] kinds = new int[paramKinds.size()];
        for (int i = 0; i < kinds.length; i++) kinds[i] = paramKinds.get(i);
        return new RefVmProgram(methodId, registerCount, instance, returnType,
                kinds, parameterRegisters, signature, pools, ops);
    }

    private static IOException unsupported(String signature, String why) {
        return new IOException("Reference VM cannot convert " + signature + ": " + why);
    }

    private static String signatureOf(Method method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence type : method.getParameterTypes()) out.append(type);
        return out.append(')').append(method.getReturnType()).toString();
    }

    private static int a(Instruction i) { return ((OneRegisterInstruction) i).getRegisterA(); }
    private static int b(Instruction i) { return ((TwoRegisterInstruction) i).getRegisterB(); }
    private static int lit(Instruction i) { return ((NarrowLiteralInstruction) i).getNarrowLiteral(); }

    private static RefVmProgram.Op op(int opcode, int a, int b, int c, int d, int e,
                                      int imm, int target) {
        return RefVmProgram.op(opcode, a, b, c, d, e, imm, target);
    }

    private static RefVmProgram.Op three(int opcode, Instruction i) {
        ThreeRegisterInstruction x = (ThreeRegisterInstruction) i;
        return op(opcode, x.getRegisterA(), x.getRegisterB(), x.getRegisterC(), 0, 0, 0, 0);
    }

    private static RefVmProgram.Op two(String signature, int opcode, Instruction i) {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return op(opcode, x.getRegisterA(), x.getRegisterA(), x.getRegisterB(), 0, 0, 0, 0);
    }

    private static RefVmProgram.Op literalOp(int opcode, Instruction i) {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return op(opcode, x.getRegisterA(), x.getRegisterB(), 0, 0, 0, lit(i), 0);
    }

    private static int branchTarget(String signature, Instruction i, int address,
                                    Map<Integer, Integer> targets) throws IOException {
        int targetAddress = address + ((OffsetInstruction) i).getCodeOffset();
        Integer target = targets.get(targetAddress);
        if (target == null) throw unsupported(signature, "branch target is not an instruction boundary");
        return target;
    }

    private static RefVmProgram.Op oneBranch(int opcode, Instruction i, String sig, int address,
                                             Map<Integer, Integer> targets) throws IOException {
        return op(opcode, a(i), 0, 0, 0, 0, 0, branchTarget(sig, i, address, targets));
    }

    private static RefVmProgram.Op twoBranch(int opcode, Instruction i, String sig, int address,
                                             Map<Integer, Integer> targets) throws IOException {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return op(opcode, x.getRegisterA(), x.getRegisterB(), 0, 0, 0, 0,
                branchTarget(sig, i, address, targets));
    }

    private static RefVmProgram.Op translate(String signature, Instruction instruction, int address,
                                             Map<Integer, Integer> targets,
                                             RefVmProgram.Pools pools) throws IOException {
        Opcode opcode = instruction.getOpcode();
        switch (opcode) {
            case NOP: return op(RefVmProgram.R_NOP, 0, 0, 0, 0, 0, 0, 0);
            case MOVE: case MOVE_FROM16: case MOVE_16:
                return op(RefVmProgram.R_MOVE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case MOVE_WIDE: case MOVE_WIDE_FROM16: case MOVE_WIDE_16:
                return op(RefVmProgram.R_MOVE_WIDE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case MOVE_OBJECT: case MOVE_OBJECT_FROM16: case MOVE_OBJECT_16:
                return op(RefVmProgram.R_MOVE_OBJECT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case MOVE_RESULT: return op(RefVmProgram.R_MOVE_RESULT, a(instruction), 0, 0, 0, 0, 0, 0);
            case MOVE_RESULT_WIDE: return op(RefVmProgram.R_MOVE_RESULT_WIDE, a(instruction), 0, 0, 0, 0, 0, 0);
            case MOVE_RESULT_OBJECT: return op(RefVmProgram.R_MOVE_RESULT_OBJECT, a(instruction), 0, 0, 0, 0, 0, 0);
            case RETURN_VOID: return op(RefVmProgram.R_RETURN_VOID, 0, 0, 0, 0, 0, 0, 0);
            case RETURN: return op(RefVmProgram.R_RETURN, a(instruction), 0, 0, 0, 0, 0, 0);
            case RETURN_WIDE: return op(RefVmProgram.R_RETURN_WIDE, a(instruction), 0, 0, 0, 0, 0, 0);
            case RETURN_OBJECT: return op(RefVmProgram.R_RETURN_OBJECT, a(instruction), 0, 0, 0, 0, 0, 0);
            case CONST_4: case CONST_16: case CONST: case CONST_HIGH16:
                return op(RefVmProgram.R_CONST, a(instruction), 0, 0, 0, 0, lit(instruction), 0);
            case CONST_WIDE_16: {
                long value = (short) ((NarrowLiteralInstruction) instruction).getNarrowLiteral();
                return op(RefVmProgram.R_CONST_WIDE, a(instruction), 0, 0, 0, 0,
                        (int) value, (int) (value >>> 32));
            }
            case CONST_WIDE_32: case CONST_WIDE: case CONST_WIDE_HIGH16: {
                long value = ((WideLiteralInstruction) instruction).getWideLiteral();
                return op(RefVmProgram.R_CONST_WIDE, a(instruction), 0, 0, 0, 0,
                        (int) value, (int) (value >>> 32));
            }
            case CONST_STRING: case CONST_STRING_JUMBO: {
                StringReference ref = (StringReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_CONST_STRING, a(instruction), 0, 0, 0, 0,
                        pools.string(ref.getString()), 0);
            }
            case CONST_CLASS: {
                TypeReference ref = (TypeReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_CONST_CLASS, a(instruction), 0, 0, 0, 0,
                        pools.type(ref.getType()), 0);
            }
            case MONITOR_ENTER: return op(RefVmProgram.R_MONITOR_ENTER, a(instruction), 0, 0, 0, 0, 0, 0);
            case MONITOR_EXIT: return op(RefVmProgram.R_MONITOR_EXIT, a(instruction), 0, 0, 0, 0, 0, 0);
            case THROW: return op(RefVmProgram.R_THROW, a(instruction), 0, 0, 0, 0, 0, 0);
            case NEG_INT: return op(RefVmProgram.R_NEG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case NOT_INT: return op(RefVmProgram.R_NOT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case INT_TO_BYTE: return op(RefVmProgram.R_INT_TO_BYTE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case INT_TO_CHAR: return op(RefVmProgram.R_INT_TO_CHAR, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case INT_TO_SHORT: return op(RefVmProgram.R_INT_TO_SHORT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case ADD_INT: return three(RefVmProgram.R_ADD, instruction);
            case SUB_INT: return three(RefVmProgram.R_SUB, instruction);
            case MUL_INT: return three(RefVmProgram.R_MUL, instruction);
            case DIV_INT: return three(RefVmProgram.R_DIV, instruction);
            case REM_INT: return three(RefVmProgram.R_REM, instruction);
            case AND_INT: return three(RefVmProgram.R_AND, instruction);
            case OR_INT: return three(RefVmProgram.R_OR, instruction);
            case XOR_INT: return three(RefVmProgram.R_XOR, instruction);
            case SHL_INT: return three(RefVmProgram.R_SHL, instruction);
            case SHR_INT: return three(RefVmProgram.R_SHR, instruction);
            case USHR_INT: return three(RefVmProgram.R_USHR, instruction);
            case ADD_INT_2ADDR: return two(signature, RefVmProgram.R_ADD, instruction);
            case SUB_INT_2ADDR: return two(signature, RefVmProgram.R_SUB, instruction);
            case MUL_INT_2ADDR: return two(signature, RefVmProgram.R_MUL, instruction);
            case DIV_INT_2ADDR: return two(signature, RefVmProgram.R_DIV, instruction);
            case REM_INT_2ADDR: return two(signature, RefVmProgram.R_REM, instruction);
            case AND_INT_2ADDR: return two(signature, RefVmProgram.R_AND, instruction);
            case OR_INT_2ADDR: return two(signature, RefVmProgram.R_OR, instruction);
            case XOR_INT_2ADDR: return two(signature, RefVmProgram.R_XOR, instruction);
            case SHL_INT_2ADDR: return two(signature, RefVmProgram.R_SHL, instruction);
            case SHR_INT_2ADDR: return two(signature, RefVmProgram.R_SHR, instruction);
            case USHR_INT_2ADDR: return two(signature, RefVmProgram.R_USHR, instruction);
            case ADD_INT_LIT16: case ADD_INT_LIT8: return literalOp(RefVmProgram.R_ADD_LIT, instruction);
            case RSUB_INT: case RSUB_INT_LIT8: return literalOp(RefVmProgram.R_RSUB_LIT, instruction);
            case MUL_INT_LIT16: case MUL_INT_LIT8: return literalOp(RefVmProgram.R_MUL_LIT, instruction);
            case DIV_INT_LIT16: case DIV_INT_LIT8: return literalOp(RefVmProgram.R_DIV_LIT, instruction);
            case REM_INT_LIT16: case REM_INT_LIT8: return literalOp(RefVmProgram.R_REM_LIT, instruction);
            case AND_INT_LIT16: case AND_INT_LIT8: return literalOp(RefVmProgram.R_AND_LIT, instruction);
            case OR_INT_LIT16: case OR_INT_LIT8: return literalOp(RefVmProgram.R_OR_LIT, instruction);
            case XOR_INT_LIT16: case XOR_INT_LIT8: return literalOp(RefVmProgram.R_XOR_LIT, instruction);
            case SHL_INT_LIT8: return literalOp(RefVmProgram.R_SHL_LIT, instruction);
            case SHR_INT_LIT8: return literalOp(RefVmProgram.R_SHR_LIT, instruction);
            case USHR_INT_LIT8: return literalOp(RefVmProgram.R_USHR_LIT, instruction);
            case GOTO: case GOTO_16: case GOTO_32:
                return op(RefVmProgram.R_GOTO, 0, 0, 0, 0, 0, 0,
                        branchTarget(signature, instruction, address, targets));
            case IF_EQZ: return oneBranch(RefVmProgram.R_IF_EQZ, instruction, signature, address, targets);
            case IF_NEZ: return oneBranch(RefVmProgram.R_IF_NEZ, instruction, signature, address, targets);
            case IF_LTZ: return oneBranch(RefVmProgram.R_IF_LTZ, instruction, signature, address, targets);
            case IF_GEZ: return oneBranch(RefVmProgram.R_IF_GEZ, instruction, signature, address, targets);
            case IF_GTZ: return oneBranch(RefVmProgram.R_IF_GTZ, instruction, signature, address, targets);
            case IF_LEZ: return oneBranch(RefVmProgram.R_IF_LEZ, instruction, signature, address, targets);
            case IF_EQ: return twoBranch(RefVmProgram.R_IF_EQ, instruction, signature, address, targets);
            case IF_NE: return twoBranch(RefVmProgram.R_IF_NE, instruction, signature, address, targets);
            case IF_LT: return twoBranch(RefVmProgram.R_IF_LT, instruction, signature, address, targets);
            case IF_GE: return twoBranch(RefVmProgram.R_IF_GE, instruction, signature, address, targets);
            case IF_GT: return twoBranch(RefVmProgram.R_IF_GT, instruction, signature, address, targets);
            case IF_LE: return twoBranch(RefVmProgram.R_IF_LE, instruction, signature, address, targets);
            case NEG_LONG: return op(RefVmProgram.R_NEG_LONG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case NOT_LONG: return op(RefVmProgram.R_NOT_LONG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case ADD_LONG: return three(RefVmProgram.R_ADD_LONG, instruction);
            case SUB_LONG: return three(RefVmProgram.R_SUB_LONG, instruction);
            case MUL_LONG: return three(RefVmProgram.R_MUL_LONG, instruction);
            case DIV_LONG: return three(RefVmProgram.R_DIV_LONG, instruction);
            case REM_LONG: return three(RefVmProgram.R_REM_LONG, instruction);
            case AND_LONG: return three(RefVmProgram.R_AND_LONG, instruction);
            case OR_LONG: return three(RefVmProgram.R_OR_LONG, instruction);
            case XOR_LONG: return three(RefVmProgram.R_XOR_LONG, instruction);
            case SHL_LONG: return three(RefVmProgram.R_SHL_LONG, instruction);
            case SHR_LONG: return three(RefVmProgram.R_SHR_LONG, instruction);
            case USHR_LONG: return three(RefVmProgram.R_USHR_LONG, instruction);
            case CMP_LONG: return three(RefVmProgram.R_CMP_LONG, instruction);
            case ADD_LONG_2ADDR: return two(signature, RefVmProgram.R_ADD_LONG, instruction);
            case SUB_LONG_2ADDR: return two(signature, RefVmProgram.R_SUB_LONG, instruction);
            case MUL_LONG_2ADDR: return two(signature, RefVmProgram.R_MUL_LONG, instruction);
            case DIV_LONG_2ADDR: return two(signature, RefVmProgram.R_DIV_LONG, instruction);
            case REM_LONG_2ADDR: return two(signature, RefVmProgram.R_REM_LONG, instruction);
            case AND_LONG_2ADDR: return two(signature, RefVmProgram.R_AND_LONG, instruction);
            case OR_LONG_2ADDR: return two(signature, RefVmProgram.R_OR_LONG, instruction);
            case XOR_LONG_2ADDR: return two(signature, RefVmProgram.R_XOR_LONG, instruction);
            case SHL_LONG_2ADDR: return two(signature, RefVmProgram.R_SHL_LONG, instruction);
            case SHR_LONG_2ADDR: return two(signature, RefVmProgram.R_SHR_LONG, instruction);
            case USHR_LONG_2ADDR: return two(signature, RefVmProgram.R_USHR_LONG, instruction);
            case INT_TO_LONG: return op(RefVmProgram.R_INT_TO_LONG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case LONG_TO_INT: return op(RefVmProgram.R_LONG_TO_INT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case NEG_FLOAT: return op(RefVmProgram.R_NEG_FLOAT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case ADD_FLOAT: return three(RefVmProgram.R_ADD_FLOAT, instruction);
            case SUB_FLOAT: return three(RefVmProgram.R_SUB_FLOAT, instruction);
            case MUL_FLOAT: return three(RefVmProgram.R_MUL_FLOAT, instruction);
            case DIV_FLOAT: return three(RefVmProgram.R_DIV_FLOAT, instruction);
            case REM_FLOAT: return three(RefVmProgram.R_REM_FLOAT, instruction);
            case CMPL_FLOAT: return three(RefVmProgram.R_CMPL_FLOAT, instruction);
            case CMPG_FLOAT: return three(RefVmProgram.R_CMPG_FLOAT, instruction);
            case ADD_FLOAT_2ADDR: return two(signature, RefVmProgram.R_ADD_FLOAT, instruction);
            case SUB_FLOAT_2ADDR: return two(signature, RefVmProgram.R_SUB_FLOAT, instruction);
            case MUL_FLOAT_2ADDR: return two(signature, RefVmProgram.R_MUL_FLOAT, instruction);
            case DIV_FLOAT_2ADDR: return two(signature, RefVmProgram.R_DIV_FLOAT, instruction);
            case REM_FLOAT_2ADDR: return two(signature, RefVmProgram.R_REM_FLOAT, instruction);
            case INT_TO_FLOAT: return op(RefVmProgram.R_INT_TO_FLOAT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case LONG_TO_FLOAT: return op(RefVmProgram.R_LONG_TO_FLOAT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case FLOAT_TO_INT: return op(RefVmProgram.R_FLOAT_TO_INT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case FLOAT_TO_LONG: return op(RefVmProgram.R_FLOAT_TO_LONG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case FLOAT_TO_DOUBLE: return op(RefVmProgram.R_FLOAT_TO_DOUBLE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case NEG_DOUBLE: return op(RefVmProgram.R_NEG_DOUBLE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case ADD_DOUBLE: return three(RefVmProgram.R_ADD_DOUBLE, instruction);
            case SUB_DOUBLE: return three(RefVmProgram.R_SUB_DOUBLE, instruction);
            case MUL_DOUBLE: return three(RefVmProgram.R_MUL_DOUBLE, instruction);
            case DIV_DOUBLE: return three(RefVmProgram.R_DIV_DOUBLE, instruction);
            case REM_DOUBLE: return three(RefVmProgram.R_REM_DOUBLE, instruction);
            case CMPL_DOUBLE: return three(RefVmProgram.R_CMPL_DOUBLE, instruction);
            case CMPG_DOUBLE: return three(RefVmProgram.R_CMPG_DOUBLE, instruction);
            case ADD_DOUBLE_2ADDR: return two(signature, RefVmProgram.R_ADD_DOUBLE, instruction);
            case SUB_DOUBLE_2ADDR: return two(signature, RefVmProgram.R_SUB_DOUBLE, instruction);
            case MUL_DOUBLE_2ADDR: return two(signature, RefVmProgram.R_MUL_DOUBLE, instruction);
            case DIV_DOUBLE_2ADDR: return two(signature, RefVmProgram.R_DIV_DOUBLE, instruction);
            case REM_DOUBLE_2ADDR: return two(signature, RefVmProgram.R_REM_DOUBLE, instruction);
            case INT_TO_DOUBLE: return op(RefVmProgram.R_INT_TO_DOUBLE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case LONG_TO_DOUBLE: return op(RefVmProgram.R_LONG_TO_DOUBLE, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case DOUBLE_TO_INT: return op(RefVmProgram.R_DOUBLE_TO_INT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case DOUBLE_TO_LONG: return op(RefVmProgram.R_DOUBLE_TO_LONG, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case DOUBLE_TO_FLOAT: return op(RefVmProgram.R_DOUBLE_TO_FLOAT, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case CHECK_CAST: {
                TypeReference ref = (TypeReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_CHECK_CAST, a(instruction), 0, 0, 0, 0,
                        pools.type(ref.getType()), 0);
            }
            case INSTANCE_OF: {
                TypeReference ref = (TypeReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_INSTANCE_OF, a(instruction), b(instruction), 0, 0, 0,
                        pools.type(ref.getType()), 0);
            }
            case NEW_INSTANCE: {
                TypeReference ref = (TypeReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_NEW_INSTANCE, a(instruction), 0, 0, 0, 0,
                        pools.type(ref.getType()), 0);
            }
            case NEW_ARRAY: {
                TypeReference ref = (TypeReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_NEW_ARRAY, a(instruction), b(instruction), 0, 0, 0,
                        pools.type(ref.getType()), 0);
            }
            case ARRAY_LENGTH:
                return op(RefVmProgram.R_ARRAY_LENGTH, a(instruction), b(instruction), 0, 0, 0, 0, 0);
            case AGET: return arrayOp(RefVmProgram.R_AGET, 0, instruction);
            case AGET_WIDE: return arrayOp(RefVmProgram.R_AGET, 1, instruction);
            case AGET_OBJECT: return arrayOp(RefVmProgram.R_AGET, 2, instruction);
            case AGET_BOOLEAN: return arrayOp(RefVmProgram.R_AGET, 3, instruction);
            case AGET_BYTE: return arrayOp(RefVmProgram.R_AGET, 4, instruction);
            case AGET_CHAR: return arrayOp(RefVmProgram.R_AGET, 5, instruction);
            case AGET_SHORT: return arrayOp(RefVmProgram.R_AGET, 6, instruction);
            case APUT: return arrayOp(RefVmProgram.R_APUT, 0, instruction);
            case APUT_WIDE: return arrayOp(RefVmProgram.R_APUT, 1, instruction);
            case APUT_OBJECT: return arrayOp(RefVmProgram.R_APUT, 2, instruction);
            case APUT_BOOLEAN: return arrayOp(RefVmProgram.R_APUT, 3, instruction);
            case APUT_BYTE: return arrayOp(RefVmProgram.R_APUT, 4, instruction);
            case APUT_CHAR: return arrayOp(RefVmProgram.R_APUT, 5, instruction);
            case APUT_SHORT: return arrayOp(RefVmProgram.R_APUT, 6, instruction);
            case IGET: case IGET_WIDE: case IGET_OBJECT: case IGET_BOOLEAN: case IGET_BYTE:
            case IGET_CHAR: case IGET_SHORT: {
                FieldReference ref = (FieldReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_IGET, a(instruction), b(instruction), 0, 0, 0,
                        pools.field(ref.getDefiningClass(), ref.getName(), ref.getType().toString()), 0);
            }
            case IPUT: case IPUT_WIDE: case IPUT_OBJECT: case IPUT_BOOLEAN: case IPUT_BYTE:
            case IPUT_CHAR: case IPUT_SHORT: {
                FieldReference ref = (FieldReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_IPUT, a(instruction), b(instruction), 0, 0, 0,
                        pools.field(ref.getDefiningClass(), ref.getName(), ref.getType().toString()), 0);
            }
            case SGET: case SGET_WIDE: case SGET_OBJECT: case SGET_BOOLEAN: case SGET_BYTE:
            case SGET_CHAR: case SGET_SHORT: {
                FieldReference ref = (FieldReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_SGET, a(instruction), 0, 0, 0, 0,
                        pools.field(ref.getDefiningClass(), ref.getName(), ref.getType().toString()), 0);
            }
            case SPUT: case SPUT_WIDE: case SPUT_OBJECT: case SPUT_BOOLEAN: case SPUT_BYTE:
            case SPUT_CHAR: case SPUT_SHORT: {
                FieldReference ref = (FieldReference) ((ReferenceInstruction) instruction).getReference();
                return op(RefVmProgram.R_SPUT, a(instruction), 0, 0, 0, 0,
                        pools.field(ref.getDefiningClass(), ref.getName(), ref.getType().toString()), 0);
            }
            case INVOKE_STATIC: return invoke(RefVmProgram.R_INVOKE_STATIC, instruction, pools);
            case INVOKE_DIRECT: return invoke(RefVmProgram.R_INVOKE_DIRECT, instruction, pools);
            case INVOKE_VIRTUAL: return invoke(RefVmProgram.R_INVOKE_VIRTUAL, instruction, pools);
            case INVOKE_SUPER: return invoke(RefVmProgram.R_INVOKE_SUPER, instruction, pools);
            case INVOKE_INTERFACE: return invoke(RefVmProgram.R_INVOKE_INTERFACE, instruction, pools);
            case INVOKE_STATIC_RANGE: return invoke(RefVmProgram.R_INVOKE_STATIC_RANGE, instruction, pools);
            case INVOKE_DIRECT_RANGE: return invoke(RefVmProgram.R_INVOKE_DIRECT_RANGE, instruction, pools);
            case INVOKE_VIRTUAL_RANGE: return invoke(RefVmProgram.R_INVOKE_VIRTUAL_RANGE, instruction, pools);
            case INVOKE_SUPER_RANGE: return invoke(RefVmProgram.R_INVOKE_SUPER_RANGE, instruction, pools);
            case INVOKE_INTERFACE_RANGE: return invoke(RefVmProgram.R_INVOKE_INTERFACE_RANGE, instruction, pools);
            default:
                return null;
        }
    }

    private static RefVmProgram.Op arrayOp(int opcode, int kind, Instruction i) {
        ThreeRegisterInstruction x = (ThreeRegisterInstruction) i;
        return op(opcode, x.getRegisterA(), x.getRegisterB(), x.getRegisterC(), 0, 0, kind, 0);
    }

    private static RefVmProgram.Op invoke(int opcode, Instruction instruction,
                                          RefVmProgram.Pools pools) throws IOException {
        MethodReference ref = (MethodReference) ((ReferenceInstruction) instruction).getReference();
        StringBuilder params = new StringBuilder();
        for (CharSequence type : ref.getParameterTypes()) params.append(type);
        int methodIndex = pools.method(ref.getDefiningClass(), ref.getName(),
                params.toString(), ref.getReturnType().toString());
        if (instruction instanceof FiveRegisterInstruction) {
            FiveRegisterInstruction five = (FiveRegisterInstruction) instruction;
            return op(opcode, five.getRegisterC(), five.getRegisterD(), five.getRegisterE(),
                    five.getRegisterF(), five.getRegisterG(), methodIndex, 0);
        }
        RegisterRangeInstruction range = (RegisterRangeInstruction) instruction;
        return op(opcode, range.getStartRegister(), range.getRegisterCount(), 0, 0, 0,
                methodIndex, 0);
    }

    private static Method rewriteAsTrampoline(Method method, int methodId, String bridgeClassSig) {
        boolean isStatic = (method.getAccessFlags() & AccessFlags.STATIC.getValue()) != 0;
        List<String> paramTypes = new ArrayList<>();
        for (CharSequence type : method.getParameterTypes()) paramTypes.add(type.toString());
        String returnType = method.getReturnType().toString();

        int parameterRegisters = isStatic ? 0 : 1;
        for (String type : paramTypes) {
            parameterRegisters += ("J".equals(type) || "D".equals(type)) ? 2 : 1;
        }
        int frame = parameterRegisters + 8;
        int base = frame - parameterRegisters;
        int arrayReg = 0;
        int idReg = 1;
        int boxReg = 2;
        int indexReg = 3;
        int valueReg = 4;

        List<Instruction> code = new ArrayList<>();
        int slots = paramTypes.size() + (isStatic ? 0 : 1);
        code.add(new ImmutableInstruction31i(Opcode.CONST, indexReg, slots));
        code.add(new ImmutableInstruction22c(Opcode.NEW_ARRAY, arrayReg, indexReg,
                new ImmutableTypeReference("[Ljava/lang/Object;")));

        int slot = 0;
        int register = base;
        if (!isStatic) {
            code.add(new ImmutableInstruction31i(Opcode.CONST, indexReg, slot));
            code.add(new ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, valueReg, register));
            code.add(new ImmutableInstruction23x(Opcode.APUT_OBJECT, valueReg, arrayReg, indexReg));
            slot++;
            register++;
        }
        for (String type : paramTypes) {
            code.add(new ImmutableInstruction31i(Opcode.CONST, indexReg, slot));
            boolean wide = "J".equals(type) || "D".equals(type);
            if (wide) {
                code.add(new ImmutableInstruction22x(Opcode.MOVE_WIDE_FROM16, valueReg, register));
            } else if (RefVmProgram.isReference(type)) {
                code.add(new ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, valueReg, register));
            } else {
                code.add(new ImmutableInstruction22x(Opcode.MOVE_FROM16, valueReg, register));
            }
            if (RefVmProgram.isReference(type)) {
                code.add(new ImmutableInstruction23x(Opcode.APUT_OBJECT, valueReg, arrayReg, indexReg));
            } else {
                String boxClass;
                String boxMethod;
                if ("J".equals(type)) { boxClass = "Ljava/lang/Long;"; boxMethod = "valueOf"; }
                else if ("F".equals(type)) { boxClass = "Ljava/lang/Float;"; boxMethod = "valueOf"; }
                else if ("D".equals(type)) { boxClass = "Ljava/lang/Double;"; boxMethod = "valueOf"; }
                else { boxClass = "Ljava/lang/Integer;"; boxMethod = "valueOf"; }
                ImmutableMethodReference boxRef = new ImmutableMethodReference(
                        boxClass, boxMethod, Collections.singletonList(type), boxClass);
                int count = wide ? 2 : 1;
                code.add(new ImmutableInstruction35c(Opcode.INVOKE_STATIC, count,
                        valueReg, wide ? valueReg + 1 : 0, 0, 0, 0, boxRef));
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, boxReg));
                code.add(new ImmutableInstruction23x(Opcode.APUT_OBJECT, boxReg, arrayReg, indexReg));
            }
            slot++;
            register += wide ? 2 : 1;
        }

        code.add(new ImmutableInstruction31i(Opcode.CONST, idReg, methodId));
        ImmutableMethodReference bridge = new ImmutableMethodReference(bridgeClassSig, "hvu",
                java.util.Arrays.asList("I", "Ljava/lang/Object;"), "Ljava/lang/Object;");
        code.add(new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, idReg, arrayReg, 0, 0, 0, bridge));
        code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, arrayReg));

        if ("V".equals(returnType)) {
            code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        } else if (RefVmProgram.isReference(returnType)) {
            code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, arrayReg,
                    new ImmutableTypeReference(returnType)));
            code.add(new ImmutableInstruction11x(Opcode.RETURN_OBJECT, arrayReg));
        } else if ("J".equals(returnType)) {
            code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, arrayReg,
                    new ImmutableTypeReference("Ljava/lang/Long;")));
            code.add(new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, arrayReg, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Long;", "longValue",
                            Collections.<String>emptyList(), "J")));
            code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, valueReg));
            code.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, valueReg));
        } else if ("D".equals(returnType)) {
            code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, arrayReg,
                    new ImmutableTypeReference("Ljava/lang/Double;")));
            code.add(new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, arrayReg, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Double;", "doubleValue",
                            Collections.<String>emptyList(), "D")));
            code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, valueReg));
            code.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, valueReg));
        } else if ("F".equals(returnType)) {
            code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, arrayReg,
                    new ImmutableTypeReference("Ljava/lang/Float;")));
            code.add(new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, arrayReg, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Float;", "floatValue",
                            Collections.<String>emptyList(), "F")));
            code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, valueReg));
            code.add(new ImmutableInstruction11x(Opcode.RETURN, valueReg));
        } else {
            code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, arrayReg,
                    new ImmutableTypeReference("Ljava/lang/Integer;")));
            code.add(new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, arrayReg, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Integer;", "intValue",
                            Collections.<String>emptyList(), "I")));
            code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, valueReg));
            code.add(new ImmutableInstruction11x(Opcode.RETURN, valueReg));
        }

        return new ImmutableMethod(method.getDefiningClass(), method.getName(),
                method.getParameters(), method.getReturnType(), method.getAccessFlags(),
                method.getAnnotations(), method.getHiddenApiRestrictions(),
                new ImmutableMethodImplementation(frame, code, null, null));
    }

    private RefVmCompiler() {}
}
