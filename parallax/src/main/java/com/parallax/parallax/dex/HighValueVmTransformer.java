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
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22b;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.parallax.parallax.Parallax;
import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.LogUtils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Opt-in high-value method compiler.
 *
 * A selected method is compiled into a private integer VM program and its ORIGINAL Dalvik
 * body is replaced, before normal DPT extraction, with a tiny Parallax16 JNI trampoline.
 * The original selected body therefore never enters the hollow DEX or Parallax.love.
 *
 * Production v1 deliberately accepts only verifier-safe static int/void methods with at
 * most four int parameters. Unsupported selected methods fail the whole pack instead of
 * silently falling back to ordinary DEX restoration.
 */
public final class HighValueVmTransformer {
    private static final byte[] ENVELOPE_MAGIC = {'P', 'V', 'M', '2'};
    private static final byte[] RAW_MAGIC = {'P', 'V', 'R', '3'};
    private static final String KEY_LABEL = "Parallax/highvalue/vm/encryption/v1/";
    private static final String AAD_PREFIX = "Parallax/highvalue/vm/payload/v1/";
    private static final String OPS_KEY_LABEL = "Parallax/highvalue/vm/ops/v1/";
    private static final String OPS_PROGRAM_LABEL = "Parallax/highvalue/vm/ops/program/v1/";
    private static final String OPS_TAG_LABEL = "Parallax/highvalue/vm/ops/tag/v1/";
    private static final int NONCE_SIZE = 12;
    private static final int OP_NONCE_SIZE = 8;
    private static final int OP_TAG_SIZE = 16;
    private static final int OP_BYTES = 12;
    private static final SecureRandom RANDOM = new SecureRandom();

    // Keep in sync with shell/src/main/cpp/parallax_vm.cpp.
    public static final int OP_NOP = 0;
    public static final int OP_CONST = 1;
    public static final int OP_MOVE = 2;
    public static final int OP_NEG = 3;
    public static final int OP_NOT = 4;
    public static final int OP_BYTE = 5;
    public static final int OP_CHAR = 6;
    public static final int OP_SHORT = 7;
    public static final int OP_ADD = 10;
    public static final int OP_SUB = 11;
    public static final int OP_MUL = 12;
    public static final int OP_DIV = 13;
    public static final int OP_REM = 14;
    public static final int OP_AND = 15;
    public static final int OP_OR = 16;
    public static final int OP_XOR = 17;
    public static final int OP_SHL = 18;
    public static final int OP_SHR = 19;
    public static final int OP_USHR = 20;
    public static final int OP_ADD_LIT = 21;
    public static final int OP_RSUB_LIT = 22;
    public static final int OP_MUL_LIT = 23;
    public static final int OP_DIV_LIT = 24;
    public static final int OP_REM_LIT = 25;
    public static final int OP_AND_LIT = 26;
    public static final int OP_OR_LIT = 27;
    public static final int OP_XOR_LIT = 28;
    public static final int OP_SHL_LIT = 29;
    public static final int OP_SHR_LIT = 30;
    public static final int OP_USHR_LIT = 31;
    public static final int OP_GOTO = 40;
    public static final int OP_IF_EQZ = 41;
    public static final int OP_IF_NEZ = 42;
    public static final int OP_IF_LTZ = 43;
    public static final int OP_IF_GEZ = 44;
    public static final int OP_IF_GTZ = 45;
    public static final int OP_IF_LEZ = 46;
    public static final int OP_IF_EQ = 47;
    public static final int OP_IF_NE = 48;
    public static final int OP_IF_LT = 49;
    public static final int OP_IF_GE = 50;
    public static final int OP_IF_GT = 51;
    public static final int OP_IF_LE = 52;
    public static final int OP_RETURN = 60;
    public static final int OP_RETURN_VOID = 61;
    public static final int OP_CONST_WIDE = 62;
    public static final int OP_MOVE_WIDE = 63;
    public static final int OP_ADD_LONG = 64;
    public static final int OP_SUB_LONG = 65;
    public static final int OP_MUL_LONG = 66;
    public static final int OP_DIV_LONG = 67;
    public static final int OP_REM_LONG = 68;
    public static final int OP_AND_LONG = 69;
    public static final int OP_OR_LONG = 70;
    public static final int OP_XOR_LONG = 71;
    public static final int OP_SHL_LONG = 72;
    public static final int OP_SHR_LONG = 73;
    public static final int OP_USHR_LONG = 74;
    public static final int OP_NEG_LONG = 75;
    public static final int OP_NOT_LONG = 76;
    public static final int OP_CMP_LONG = 77;
    public static final int OP_INT_TO_LONG = 78;
    public static final int OP_LONG_TO_INT = 79;
    public static final int OP_RETURN_LONG = 80;
    public static final int OP_ADD_FLOAT = 81;
    public static final int OP_SUB_FLOAT = 82;
    public static final int OP_MUL_FLOAT = 83;
    public static final int OP_DIV_FLOAT = 84;
    public static final int OP_REM_FLOAT = 85;
    public static final int OP_NEG_FLOAT = 86;
    public static final int OP_CMPL_FLOAT = 87;
    public static final int OP_CMPG_FLOAT = 88;
    public static final int OP_INT_TO_FLOAT = 89;
    public static final int OP_LONG_TO_FLOAT = 90;
    public static final int OP_FLOAT_TO_INT = 91;
    public static final int OP_FLOAT_TO_LONG = 92;
    public static final int OP_FLOAT_TO_DOUBLE = 93;
    public static final int OP_ADD_DOUBLE = 94;
    public static final int OP_SUB_DOUBLE = 95;
    public static final int OP_MUL_DOUBLE = 96;
    public static final int OP_DIV_DOUBLE = 97;
    public static final int OP_REM_DOUBLE = 98;
    public static final int OP_NEG_DOUBLE = 99;
    public static final int OP_CMPL_DOUBLE = 100;
    public static final int OP_CMPG_DOUBLE = 101;
    public static final int OP_INT_TO_DOUBLE = 102;
    public static final int OP_LONG_TO_DOUBLE = 103;
    public static final int OP_DOUBLE_TO_INT = 104;
    public static final int OP_DOUBLE_TO_LONG = 105;
    public static final int OP_DOUBLE_TO_FLOAT = 106;
    // JNI-backed int[] interpreter operations; PVM2 classic only.
    public static final int OP_ARRAY_LENGTH = 107;
    public static final int OP_AGET_INT = 108;
    public static final int OP_APUT_INT = 109;

    private HighValueVmTransformer() {}

    public static final class Rule {
        private final String source;
        private final Pattern pattern;
        private int matches;

        Rule(String source) {
            this.source = source;
            StringBuilder regex = new StringBuilder("^");
            for (int i = 0; i < source.length(); i++) {
                char ch = source.charAt(i);
                if (ch == '*') regex.append(".*");
                else if (ch == '?') regex.append('.');
                else regex.append(Pattern.quote(String.valueOf(ch)));
            }
            this.pattern = Pattern.compile(regex.append('$').toString());
        }

        boolean matches(String signature) {
            if (!pattern.matcher(signature).matches()) return false;
            matches++;
            return true;
        }

        public String getSource() { return source; }
        public int getMatches() { return matches; }
    }

    public static final class VmOp {
        final int opcode, a, b, c, imm, target;
        VmOp(int opcode, int a, int b, int c, int imm, int target) {
            this.opcode = opcode; this.a = a; this.b = b; this.c = c;
            this.imm = imm; this.target = target;
        }
    }

    public static final class Program {
        static final int RETURN_VOID = 0;
        static final int RETURN_INT = 1;
        static final int RETURN_LONG = 2;
        static final int RETURN_FLOAT = 3;
        static final int RETURN_DOUBLE = 4;

        final int id, registerCount, parameterCount, parameterRegisters, parameterTypes, returnType;
        final boolean returnsValue;
        final boolean doubleArguments;
        final String signature;
        final List<VmOp> ops;
        Program(int id, int registerCount, int parameterCount, int parameterRegisters,
                int parameterTypes, int returnType, List<VmOp> ops) {
            this(id, registerCount, parameterCount, parameterRegisters, parameterTypes,
                    returnType, false, null, ops);
        }

        Program(int id, int registerCount, int parameterCount, int parameterRegisters,
                int parameterTypes, int returnType, boolean doubleArguments, List<VmOp> ops) {
            this(id, registerCount, parameterCount, parameterRegisters, parameterTypes,
                    returnType, doubleArguments, null, ops);
        }

        Program(int id, int registerCount, int parameterCount, int parameterRegisters,
                int parameterTypes, int returnType, boolean doubleArguments,
                String signature, List<VmOp> ops) {
            this.id = id; this.registerCount = registerCount; this.parameterCount = parameterCount;
            this.parameterRegisters = parameterRegisters; this.parameterTypes = parameterTypes;
            this.returnType = returnType; this.returnsValue = returnType != RETURN_VOID;
            this.doubleArguments = doubleArguments;
            this.signature = signature;
            this.ops = ops;
        }

        Program(int id, int registerCount, int parameterCount, boolean returnsValue,
                List<VmOp> ops) {
            this(id, registerCount, parameterCount, parameterCount, 0,
                    returnsValue ? RETURN_INT : RETURN_VOID, ops);
        }

        public String getSignature() { return signature; }
    }

    public static final class Result {
        private final List<Program> programs;
        private final int nextMethodId;
        Result(List<Program> programs, int nextMethodId) {
            this.programs = programs; this.nextMethodId = nextMethodId;
        }
        public List<Program> getPrograms() { return programs; }
        public int getNextMethodId() { return nextMethodId; }
    }

    public static List<Rule> loadRules(String rulesPath) throws IOException {
        if (rulesPath == null || rulesPath.trim().isEmpty()) return new ArrayList<>();
        File file = new File(rulesPath);
        if (!file.isFile()) throw new IOException("High-value method rules file not found: " + rulesPath);
        List<Rule> rules = new ArrayList<>();
        for (String raw : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (!line.isEmpty() && !line.startsWith("#")) rules.add(new Rule(line));
        }
        if (rules.isEmpty()) throw new IOException("High-value method rules file is empty: " + rulesPath);
        return rules;
    }

    public static void verifyAllRulesMatched(List<Rule> rules) throws IOException {
        List<String> missing = new ArrayList<>();
        for (Rule rule : rules) if (rule.getMatches() == 0) missing.add(rule.getSource());
        if (!missing.isEmpty()) throw new IOException(
                "High-value method rule(s) matched nothing: " + String.join(", ", missing));
    }

    public static Result transform(File inputDex, File outputDex, List<Rule> rules,
                                   int firstMethodId, String bridgeClassSig) throws IOException {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(inputDex, Opcodes.getDefault());
        List<ClassDef> rewrittenClasses = new ArrayList<>();
        List<Program> programs = new ArrayList<>();
        int nextId = firstMethodId;

        for (ClassDef classDef : dex.getClasses()) {
            List<Method> methods = new ArrayList<>();
            for (Method method : classDef.getMethods()) {
                String signature = signatureOf(method);
                boolean selected = false;
                for (Rule rule : rules) selected |= rule.matches(signature);
                if (!selected) {
                    methods.add(method);
                    continue;
                }
                Program program = compile(nextId, signature, method);
                methods.add(rewriteAsTrampoline(method, nextId, bridgeClassSig));
                programs.add(program);
                LogUtils.info("High-value VM: moved %s -> native VM id=%d", signature, nextId);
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

    public static void writeEncryptedPayload(File output, List<Program> programs, byte[] encKey)
            throws IOException {
        String buildKey = Parallax.getBuildKey();
        if (buildKey == null || buildKey.isEmpty()) {
            throw new IOException("Parallax build key is missing; cannot seal high-value VM payload");
        }
        byte[] raw = serialize(programs, encKey, buildKey);
        byte[] payloadKey = CryptoUtils.hmacSha256(encKey, KEY_LABEL + buildKey);
        byte[] nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        byte[] aad = (AAD_PREFIX + raw.length).getBytes(StandardCharsets.US_ASCII);
        byte[] ciphertext = CryptoUtils.aesGcmEncrypt(payloadKey, nonce, aad, raw);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(ENVELOPE_MAGIC);
            out.writeInt(raw.length);
            out.write(nonce);
            out.write(ciphertext);
        }
        Files.write(output.toPath(), buffer.toByteArray());
        LogUtils.info("High-value native VM payload AES-256-GCM sealed: methods=%d raw=%d encrypted=%d",
                programs.size(), raw.length, buffer.size());
        Arrays.fill(raw, (byte) 0);
        Arrays.fill(payloadKey, (byte) 0);
        Arrays.fill(aad, (byte) 0);
    }

    private static byte[] serialize(List<Program> programs, byte[] encKey, String buildKey)
            throws IOException {
        byte[] opKey = CryptoUtils.hmacSha256(encKey, OPS_KEY_LABEL + buildKey);
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(buffer)) {
                out.write(RAW_MAGIC);
                out.writeInt(programs.size());
                for (Program p : programs) {
                    out.writeInt(p.id);
                    out.writeShort(p.registerCount);
                    out.writeByte(p.parameterCount);
                    out.writeByte(p.parameterRegisters);
                    out.writeByte(p.parameterTypes);
                    out.writeByte(p.returnType | (p.doubleArguments ? 0x80 : 0));
                    out.writeInt(p.ops.size());

                    byte[] nonce = new byte[OP_NONCE_SIZE];
                    RANDOM.nextBytes(nonce);
                    byte[] plain = encodeOps(p.ops);
                    byte[] programKey = CryptoUtils.hmacSha256(
                            opKey, OPS_PROGRAM_LABEL + p.id);
                    byte[] cipher = xorStream(programKey, nonce, plain);
                    byte[] tagMaterial = concat(
                            OPS_TAG_LABEL.getBytes(StandardCharsets.US_ASCII), nonce, cipher);
                    byte[] tag = CryptoUtils.hmacSha256(programKey, tagMaterial);

                    out.write(nonce);
                    out.write(tag, 0, OP_TAG_SIZE);
                    out.write(cipher);
                    Arrays.fill(programKey, (byte) 0);
                    Arrays.fill(plain, (byte) 0);
                    Arrays.fill(cipher, (byte) 0);
                    Arrays.fill(tag, (byte) 0);
                    Arrays.fill(tagMaterial, (byte) 0);
                }
            }
            return buffer.toByteArray();
        } finally {
            Arrays.fill(opKey, (byte) 0);
        }
    }

    private static byte[] encodeOps(List<VmOp> ops) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(ops.size() * OP_BYTES);
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            for (VmOp op : ops) {
                out.writeByte(op.opcode); out.writeByte(op.a);
                out.writeByte(op.b); out.writeByte(op.c);
                out.writeInt(op.imm); out.writeInt(op.target);
            }
        }
        return buffer.toByteArray();
    }

    private static byte[] xorStream(byte[] key, byte[] nonce, byte[] input) {
        byte[] output = new byte[input.length];
        for (int offset = 0, counter = 0; offset < input.length; ++counter) {
            byte[] block = CryptoUtils.hmacSha256(key, concat(nonce, be32(counter)));
            int take = Math.min(block.length, input.length - offset);
            for (int i = 0; i < take; ++i) output[offset + i] = (byte) (input[offset + i] ^ block[i]);
            offset += take;
            Arrays.fill(block, (byte) 0);
        }
        return output;
    }

    private static byte[] be32(int value) {
        return new byte[]{
                (byte) (value >>> 24), (byte) (value >>> 16),
                (byte) (value >>> 8), (byte) value
        };
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static String signatureOf(Method method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence type : method.getParameterTypes()) out.append(type);
        return out.append(')').append(method.getReturnType()).toString();
    }

    /** Narrow Z/B/S/C primitives use an ordinary 32-bit Dalvik/JNI register. */
    static boolean isInt32Primitive(CharSequence type) {
        return "I".contentEquals(type) || "Z".contentEquals(type)
                || "B".contentEquals(type) || "S".contentEquals(type)
                || "C".contentEquals(type);
    }

    private static boolean isNarrowPrimitive(String type) {
        return "Z".equals(type) || "B".equals(type)
                || "S".equals(type) || "C".equals(type);
    }

    private static boolean requiresDoubleBridge(Method method, int returnType) {
        List<? extends CharSequence> types = method.getParameterTypes();
        if (types.isEmpty()) return false;
        boolean allFloat = true;
        boolean allDouble = true;
        for (CharSequence type : types) {
            if (!"F".contentEquals(type)) allFloat = false;
            if (!"D".contentEquals(type)) allDouble = false;
        }
        if (allFloat && (returnType == Program.RETURN_FLOAT
                || returnType == Program.RETURN_VOID)) return false;
        if (allDouble && (returnType == Program.RETURN_DOUBLE
                || returnType == Program.RETURN_VOID)) return false;
        return true;
    }

    static Program compile(int methodId, String signature, Method method) throws IOException {
        int flags = method.getAccessFlags();
        // Pure integer instance methods also qualify. Their unused object receiver is
        // represented by an integer zero in the VM register file. Methods referencing
        // 'this' require object opcodes, which are not in the compiler's safe subset.
        boolean instance = (flags & AccessFlags.STATIC.getValue()) == 0;
        boolean intArray = !instance && method.getParameterTypes().size() == 1
                && "[I".contentEquals(method.getParameterTypes().get(0));
        if ((flags & (AccessFlags.NATIVE.getValue() | AccessFlags.ABSTRACT.getValue())) != 0
                || "<init>".equals(method.getName()) || "<clinit>".equals(method.getName())) {
            throw unsupported(signature, "native/abstract/constructor methods are not eligible");
        }
        if (method.getParameterTypes().size() > (instance ? 3 : 4)) {
            throw unsupported(signature, "maximum four VM argument slots (including receiver)");
        }
        if (instance) {
            if (!(isInt32Primitive(method.getReturnType())
                    || "V".equals(method.getReturnType()))) {
                throw unsupported(signature, "instance VM requires integral/void return");
            }
            for (CharSequence type : method.getParameterTypes()) {
                if (!isInt32Primitive(type)) {
                    throw unsupported(signature, "instance VM requires integral parameters");
                }
            }
        }

        int parameterRegisters = instance ? 1 : 0;
        int parameterTypes = 0;
        boolean hasLongParam = false;
        boolean hasFloatParam = false;
        boolean hasDoubleParam = false;
        for (int i = 0; i < method.getParameterTypes().size(); i++) {
            String type = method.getParameterTypes().get(i).toString();
            int kind;
            int width;
            if (isInt32Primitive(type) || (intArray && "[I".equals(type))) {
                kind = 0; width = 1;
            }
            else if ("J".equals(type)) { kind = 1; width = 2; hasLongParam = true; }
            else if ("F".equals(type)) { kind = 2; width = 1; hasFloatParam = true; }
            else if ("D".equals(type)) { kind = 3; width = 2; hasDoubleParam = true; }
            else throw unsupported(signature, "VM requires supported primitive parameter types");
            parameterRegisters += width;
            parameterTypes |= kind << ((i + (instance ? 1 : 0)) * 2);
        }

        String returnTypeName = method.getReturnType().toString();
        int returnType;
        if ("V".equals(returnTypeName)) returnType = Program.RETURN_VOID;
        else if (isInt32Primitive(returnTypeName)) returnType = Program.RETURN_INT;
        else if ("J".equals(returnTypeName)) returnType = Program.RETURN_LONG;
        else if ("F".equals(returnTypeName)) returnType = Program.RETURN_FLOAT;
        else if ("D".equals(returnTypeName)) returnType = Program.RETURN_DOUBLE;
        else throw unsupported(signature, "VM return must be supported primitive or void");
        if (intArray && returnType != Program.RETURN_INT
                && returnType != Program.RETURN_VOID) {
            throw unsupported(signature, "int[] VM supports only int/void returns");
        }

        boolean floating = hasFloatParam || hasDoubleParam
                || returnType == Program.RETURN_FLOAT || returnType == Program.RETURN_DOUBLE;
        if (floating && hasLongParam) {
            throw unsupported(signature, "v2 cannot combine long with float/double parameters");
        }
        boolean uplift = floating && requiresDoubleBridge(method, returnType);

        MethodImplementation impl = method.getImplementation();
        if (impl == null) throw unsupported(signature, "method has no implementation");
        if (!impl.getTryBlocks().isEmpty()) throw unsupported(signature, "try/catch is not supported");
        int registerCount = impl.getRegisterCount();
        if (registerCount <= 0 || registerCount > 255 || registerCount < parameterRegisters) {
            throw unsupported(signature, "register layout outside VM limits");
        }


        // Compile Dalvik switch tables to native VM comparisons. Only bounded,
        // integral switches are eligible; reference/object logic remains excluded.
        List<Instruction> insns = new ArrayList<>();
        Map<Integer, Instruction> originalAddresses = new LinkedHashMap<>();
        int address = 0;
        boolean hasSwitch = false;
        for (Instruction i : impl.getInstructions()) {
            originalAddresses.put(address, i);
            insns.add(i);
            if (isVmSwitch(i.getOpcode())) hasSwitch = true;
            address += i.getCodeUnits();
        }
        if (intArray && hasSwitch) {
            throw unsupported(signature, "int[] switch needs object-aware register relocation");
        }
        if (intArray) {
            int arrayRegister = registerCount - 1;
            boolean arrayOperation = false;
            for (Instruction instruction : insns) {
                Opcode opcode = instruction.getOpcode();
                if (opcode == Opcode.ARRAY_LENGTH) {
                    TwoRegisterInstruction pair = (TwoRegisterInstruction) instruction;
                    if (pair.getRegisterB() != arrayRegister
                            || pair.getRegisterA() == arrayRegister) {
                        throw unsupported(signature, "array-length must use unchanged int[] parameter");
                    }
                    arrayOperation = true;
                } else if (opcode == Opcode.AGET || opcode == Opcode.APUT) {
                    ThreeRegisterInstruction tri = (ThreeRegisterInstruction) instruction;
                    if (tri.getRegisterB() != arrayRegister
                            || tri.getRegisterA() == arrayRegister
                            || tri.getRegisterC() == arrayRegister) {
                        throw unsupported(signature, "int[] accesses need original array register");
                    }
                    arrayOperation = true;
                } else if (arrayRegisterUsedAsPrimitive(instruction, arrayRegister)) {
                    throw unsupported(signature, "array reference used as a primitive register");
                }
            }
            if (!arrayOperation) {
                throw unsupported(signature, "no JNI-supported array operations");
            }
        }
        if (hasSwitch && registerCount == 255) {
            throw unsupported(signature, "switch needs an additional VM register");
        }
        int prefixSize = hasSwitch ? parameterRegisters : 0;
        Map<Integer, Integer> addressToIndex = new LinkedHashMap<>();
        address = 0;
        int nextPc = prefixSize;
        for (Instruction i : insns) {
            Opcode opcode = i.getOpcode();
            if (!isVmSwitchPayload(opcode)) {
                addressToIndex.put(address, nextPc);
                if (isVmSwitch(opcode)) {
                    SwitchPayload payload = resolveSwitchPayload(
                            signature, i, address, originalAddresses);
                    nextPc += 2 * payload.getSwitchElements().size();
                } else nextPc++;
            }
            address += i.getCodeUnits();
        }
        List<VmOp> ops = new ArrayList<>(nextPc);
        if (hasSwitch) {
            // Inserting one scratch register shifts native parameter placement.
            // Copy each raw parameter word back down once, at VM entry only.
            int oldBase = registerCount - parameterRegisters;
            for (int r = 0; r < parameterRegisters; r++) {
                ops.add(v(OP_MOVE, oldBase + r, oldBase + r + 1, 0, 0, 0));
            }
        }
        address = 0;
        for (Instruction i : insns) {
            Opcode opcode = i.getOpcode();
            if (isVmSwitchPayload(opcode)) {
                // Payload is a data table, not executable Dalvik instructions.
            } else if (isVmSwitch(opcode)) {
                SwitchPayload payload = resolveSwitchPayload(
                        signature, i, address, originalAddresses);
                int tested = ((OneRegisterInstruction) i).getRegisterA();
                for (SwitchElement element : payload.getSwitchElements()) {
                    Integer destination = addressToIndex.get(address + element.getOffset());
                    if (destination == null) {
                        throw unsupported(signature, "switch targets non-executable instruction");
                    }
                    ops.add(v(OP_CONST, registerCount, 0, 0, element.getKey(), 0));
                    ops.add(v(OP_IF_EQ, tested, registerCount, 0, 0, destination));
                }
            } else {
                ops.add(translate(signature, i, address, addressToIndex));
            }
            address += i.getCodeUnits();
        }
        return new Program(methodId, registerCount + (hasSwitch ? 1 : 0),
                method.getParameterTypes().size() + (instance ? 1 : 0),
                parameterRegisters, parameterTypes, returnType, uplift, signature, ops);
    }


    /** A JNI reference must never be treated as a numeric VM register. */
    static boolean arrayRegisterUsedAsPrimitive(Instruction i, int arrayRegister) {
        Opcode op = i.getOpcode();
        if (op == Opcode.ARRAY_LENGTH || op == Opcode.AGET || op == Opcode.APUT) return false;
        if (op == Opcode.NOP || op == Opcode.RETURN_VOID
                || op == Opcode.GOTO || op == Opcode.GOTO_16 || op == Opcode.GOTO_32) return false;
        if (op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16
                || op == Opcode.MOVE_OBJECT_16 || isVmSwitch(op) || isVmSwitchPayload(op)) return true;
        String name = op.name();
        if (name.contains("WIDE") || name.contains("LONG") || name.contains("FLOAT")
                || name.contains("DOUBLE")) return true;
        if (i instanceof ThreeRegisterInstruction) {
            ThreeRegisterInstruction x = (ThreeRegisterInstruction) i;
            return x.getRegisterA() == arrayRegister || x.getRegisterB() == arrayRegister
                    || x.getRegisterC() == arrayRegister;
        }
        if (i instanceof TwoRegisterInstruction) {
            TwoRegisterInstruction x = (TwoRegisterInstruction) i;
            return x.getRegisterA() == arrayRegister || x.getRegisterB() == arrayRegister;
        }
        return i instanceof OneRegisterInstruction
                && ((OneRegisterInstruction) i).getRegisterA() == arrayRegister;
    }

    private static boolean isVmSwitch(Opcode op) {
        return op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH;
    }

    private static boolean isVmSwitchPayload(Opcode op) {
        return op == Opcode.PACKED_SWITCH_PAYLOAD || op == Opcode.SPARSE_SWITCH_PAYLOAD;
    }

    private static SwitchPayload resolveSwitchPayload(String signature, Instruction instruction,
             int address, Map<Integer, Instruction> originals) throws IOException {
        int location = address + ((OffsetInstruction) instruction).getCodeOffset();
        Instruction payload = originals.get(location);
        Opcode expected = instruction.getOpcode() == Opcode.PACKED_SWITCH
                ? Opcode.PACKED_SWITCH_PAYLOAD : Opcode.SPARSE_SWITCH_PAYLOAD;
        if (payload == null || payload.getOpcode() != expected
                || !(payload instanceof SwitchPayload)) {
            throw unsupported(signature, "invalid or missing switch payload");
        }
        SwitchPayload out = (SwitchPayload) payload;
        if (out.getSwitchElements().size() > 64) {
            throw unsupported(signature, "switch exceeds 64 supported cases");
        }
        return out;
    }

    private static IOException unsupported(String signature, String why) {
        return new IOException("High-value VM cannot convert " + signature + ": " + why);
    }

    private static int branchTarget(String signature, Instruction i, int address,
                                    Map<Integer, Integer> targets) throws IOException {
        int targetAddress = address + ((OffsetInstruction) i).getCodeOffset();
        Integer target = targets.get(targetAddress);
        if (target == null) throw unsupported(signature, "branch target is not an instruction boundary");
        return target;
    }

    private static VmOp translate(String signature, Instruction i, int address,
                                  Map<Integer, Integer> targets) throws IOException {
        Opcode op = i.getOpcode();
        switch (op) {
            case ARRAY_LENGTH: return v(OP_ARRAY_LENGTH, a(i), b(i), 0, 0, 0);
            case AGET: return three(OP_AGET_INT, i);
            case APUT: return three(OP_APUT_INT, i);
            case NOP: return v(OP_NOP, 0, 0, 0, 0, 0);
            case CONST_4: case CONST_16: case CONST: case CONST_HIGH16:
                return v(OP_CONST, a(i), 0, 0, lit(i), 0);
            case CONST_WIDE_16: {
                long value = (short) ((NarrowLiteralInstruction) i).getNarrowLiteral();
                return v(OP_CONST_WIDE, a(i), 0, 0, (int) value, (int) (value >>> 32));
            }
            case CONST_WIDE_32: {
                long value = ((NarrowLiteralInstruction) i).getNarrowLiteral();
                return v(OP_CONST_WIDE, a(i), 0, 0, (int) value, (int) (value >>> 32));
            }
            case CONST_WIDE: {
                long value = ((WideLiteralInstruction) i).getWideLiteral();
                return v(OP_CONST_WIDE, a(i), 0, 0, (int) value, (int) (value >>> 32));
            }
            case CONST_WIDE_HIGH16: {
                long value = ((WideLiteralInstruction) i).getWideLiteral();
                return v(OP_CONST_WIDE, a(i), 0, 0, (int) value, (int) (value >>> 32));
            }
            case MOVE: case MOVE_FROM16: case MOVE_16:
                return v(OP_MOVE, a(i), b(i), 0, 0, 0);
            case MOVE_WIDE: case MOVE_WIDE_FROM16: case MOVE_WIDE_16:
                return v(OP_MOVE_WIDE, a(i), b(i), 0, 0, 0);
            case NEG_LONG: return v(OP_NEG_LONG, a(i), b(i), 0, 0, 0);
            case NOT_LONG: return v(OP_NOT_LONG, a(i), b(i), 0, 0, 0);
            case INT_TO_LONG: return v(OP_INT_TO_LONG, a(i), b(i), 0, 0, 0);
            case LONG_TO_INT: return v(OP_LONG_TO_INT, a(i), b(i), 0, 0, 0);
            case CMP_LONG: return three(OP_CMP_LONG, i);
            case ADD_LONG: return three(OP_ADD_LONG, i);
            case SUB_LONG: return three(OP_SUB_LONG, i);
            case MUL_LONG: return three(OP_MUL_LONG, i);
            case DIV_LONG: return three(OP_DIV_LONG, i);
            case REM_LONG: return three(OP_REM_LONG, i);
            case AND_LONG: return three(OP_AND_LONG, i);
            case OR_LONG: return three(OP_OR_LONG, i);
            case XOR_LONG: return three(OP_XOR_LONG, i);
            case SHL_LONG: return three(OP_SHL_LONG, i);
            case SHR_LONG: return three(OP_SHR_LONG, i);
            case USHR_LONG: return three(OP_USHR_LONG, i);
            case ADD_LONG_2ADDR: return two(OP_ADD_LONG, i);
            case SUB_LONG_2ADDR: return two(OP_SUB_LONG, i);
            case MUL_LONG_2ADDR: return two(OP_MUL_LONG, i);
            case DIV_LONG_2ADDR: return two(OP_DIV_LONG, i);
            case REM_LONG_2ADDR: return two(OP_REM_LONG, i);
            case AND_LONG_2ADDR: return two(OP_AND_LONG, i);
            case OR_LONG_2ADDR: return two(OP_OR_LONG, i);
            case XOR_LONG_2ADDR: return two(OP_XOR_LONG, i);
            case SHL_LONG_2ADDR: return two(OP_SHL_LONG, i);
            case SHR_LONG_2ADDR: return two(OP_SHR_LONG, i);
            case USHR_LONG_2ADDR: return two(OP_USHR_LONG, i);
            case NEG_INT: return v(OP_NEG, a(i), b(i), 0, 0, 0);
            case NOT_INT: return v(OP_NOT, a(i), b(i), 0, 0, 0);
            case INT_TO_BYTE: return v(OP_BYTE, a(i), b(i), 0, 0, 0);
            case INT_TO_CHAR: return v(OP_CHAR, a(i), b(i), 0, 0, 0);
            case INT_TO_SHORT: return v(OP_SHORT, a(i), b(i), 0, 0, 0);
            case ADD_INT: return three(OP_ADD, i); case SUB_INT: return three(OP_SUB, i);
            case MUL_INT: return three(OP_MUL, i); case DIV_INT: return three(OP_DIV, i);
            case REM_INT: return three(OP_REM, i); case AND_INT: return three(OP_AND, i);
            case OR_INT: return three(OP_OR, i); case XOR_INT: return three(OP_XOR, i);
            case SHL_INT: return three(OP_SHL, i); case SHR_INT: return three(OP_SHR, i);
            case USHR_INT: return three(OP_USHR, i);
            case ADD_INT_2ADDR: return two(OP_ADD, i); case SUB_INT_2ADDR: return two(OP_SUB, i);
            case MUL_INT_2ADDR: return two(OP_MUL, i); case DIV_INT_2ADDR: return two(OP_DIV, i);
            case REM_INT_2ADDR: return two(OP_REM, i); case AND_INT_2ADDR: return two(OP_AND, i);
            case OR_INT_2ADDR: return two(OP_OR, i); case XOR_INT_2ADDR: return two(OP_XOR, i);
            case SHL_INT_2ADDR: return two(OP_SHL, i); case SHR_INT_2ADDR: return two(OP_SHR, i);
            case USHR_INT_2ADDR: return two(OP_USHR, i);
            case ADD_INT_LIT8: case ADD_INT_LIT16: return literalOp(OP_ADD_LIT, i);
            case RSUB_INT: case RSUB_INT_LIT8: return literalOp(OP_RSUB_LIT, i);
            case MUL_INT_LIT8: case MUL_INT_LIT16: return literalOp(OP_MUL_LIT, i);
            case DIV_INT_LIT8: case DIV_INT_LIT16: return literalOp(OP_DIV_LIT, i);
            case REM_INT_LIT8: case REM_INT_LIT16: return literalOp(OP_REM_LIT, i);
            case AND_INT_LIT8: case AND_INT_LIT16: return literalOp(OP_AND_LIT, i);
            case OR_INT_LIT8: case OR_INT_LIT16: return literalOp(OP_OR_LIT, i);
            case XOR_INT_LIT8: case XOR_INT_LIT16: return literalOp(OP_XOR_LIT, i);
            case SHL_INT_LIT8: return literalOp(OP_SHL_LIT, i);
            case SHR_INT_LIT8: return literalOp(OP_SHR_LIT, i);
            case USHR_INT_LIT8: return literalOp(OP_USHR_LIT, i);
            case GOTO: case GOTO_16: case GOTO_32:
                return v(OP_GOTO, 0, 0, 0, 0, branchTarget(signature, i, address, targets));
            case IF_EQZ: return oneBranch(OP_IF_EQZ, i, signature, address, targets);
            case IF_NEZ: return oneBranch(OP_IF_NEZ, i, signature, address, targets);
            case IF_LTZ: return oneBranch(OP_IF_LTZ, i, signature, address, targets);
            case IF_GEZ: return oneBranch(OP_IF_GEZ, i, signature, address, targets);
            case IF_GTZ: return oneBranch(OP_IF_GTZ, i, signature, address, targets);
            case IF_LEZ: return oneBranch(OP_IF_LEZ, i, signature, address, targets);
            case IF_EQ: return twoBranch(OP_IF_EQ, i, signature, address, targets);
            case IF_NE: return twoBranch(OP_IF_NE, i, signature, address, targets);
            case IF_LT: return twoBranch(OP_IF_LT, i, signature, address, targets);
            case IF_GE: return twoBranch(OP_IF_GE, i, signature, address, targets);
            case IF_GT: return twoBranch(OP_IF_GT, i, signature, address, targets);
            case IF_LE: return twoBranch(OP_IF_LE, i, signature, address, targets);
            case ADD_FLOAT: return three(OP_ADD_FLOAT, i);
            case SUB_FLOAT: return three(OP_SUB_FLOAT, i);
            case MUL_FLOAT: return three(OP_MUL_FLOAT, i);
            case DIV_FLOAT: return three(OP_DIV_FLOAT, i);
            case REM_FLOAT: return three(OP_REM_FLOAT, i);
            case ADD_FLOAT_2ADDR: return two(OP_ADD_FLOAT, i);
            case SUB_FLOAT_2ADDR: return two(OP_SUB_FLOAT, i);
            case MUL_FLOAT_2ADDR: return two(OP_MUL_FLOAT, i);
            case DIV_FLOAT_2ADDR: return two(OP_DIV_FLOAT, i);
            case REM_FLOAT_2ADDR: return two(OP_REM_FLOAT, i);
            case NEG_FLOAT: return v(OP_NEG_FLOAT, a(i), b(i), 0, 0, 0);
            case CMPL_FLOAT: return three(OP_CMPL_FLOAT, i);
            case CMPG_FLOAT: return three(OP_CMPG_FLOAT, i);
            case INT_TO_FLOAT: return v(OP_INT_TO_FLOAT, a(i), b(i), 0, 0, 0);
            case LONG_TO_FLOAT: return v(OP_LONG_TO_FLOAT, a(i), b(i), 0, 0, 0);
            case FLOAT_TO_INT: return v(OP_FLOAT_TO_INT, a(i), b(i), 0, 0, 0);
            case FLOAT_TO_LONG: return v(OP_FLOAT_TO_LONG, a(i), b(i), 0, 0, 0);
            case FLOAT_TO_DOUBLE: return v(OP_FLOAT_TO_DOUBLE, a(i), b(i), 0, 0, 0);
            case ADD_DOUBLE: return three(OP_ADD_DOUBLE, i);
            case SUB_DOUBLE: return three(OP_SUB_DOUBLE, i);
            case MUL_DOUBLE: return three(OP_MUL_DOUBLE, i);
            case DIV_DOUBLE: return three(OP_DIV_DOUBLE, i);
            case REM_DOUBLE: return three(OP_REM_DOUBLE, i);
            case ADD_DOUBLE_2ADDR: return two(OP_ADD_DOUBLE, i);
            case SUB_DOUBLE_2ADDR: return two(OP_SUB_DOUBLE, i);
            case MUL_DOUBLE_2ADDR: return two(OP_MUL_DOUBLE, i);
            case DIV_DOUBLE_2ADDR: return two(OP_DIV_DOUBLE, i);
            case REM_DOUBLE_2ADDR: return two(OP_REM_DOUBLE, i);
            case NEG_DOUBLE: return v(OP_NEG_DOUBLE, a(i), b(i), 0, 0, 0);
            case CMPL_DOUBLE: return three(OP_CMPL_DOUBLE, i);
            case CMPG_DOUBLE: return three(OP_CMPG_DOUBLE, i);
            case INT_TO_DOUBLE: return v(OP_INT_TO_DOUBLE, a(i), b(i), 0, 0, 0);
            case LONG_TO_DOUBLE: return v(OP_LONG_TO_DOUBLE, a(i), b(i), 0, 0, 0);
            case DOUBLE_TO_INT: return v(OP_DOUBLE_TO_INT, a(i), b(i), 0, 0, 0);
            case DOUBLE_TO_LONG: return v(OP_DOUBLE_TO_LONG, a(i), b(i), 0, 0, 0);
            case DOUBLE_TO_FLOAT: return v(OP_DOUBLE_TO_FLOAT, a(i), b(i), 0, 0, 0);
            case RETURN: return v(OP_RETURN, a(i), 0, 0, 0, 0);
            case RETURN_WIDE: return v(OP_RETURN_LONG, a(i), 0, 0, 0, 0);
            case RETURN_VOID: return v(OP_RETURN_VOID, 0, 0, 0, 0, 0);
            default: throw unsupported(signature, "unsupported opcode " + op);
        }
    }

    private static int a(Instruction i) { return ((OneRegisterInstruction) i).getRegisterA(); }
    private static int b(Instruction i) { return ((TwoRegisterInstruction) i).getRegisterB(); }
    private static int lit(Instruction i) { return ((NarrowLiteralInstruction) i).getNarrowLiteral(); }
    private static VmOp v(int op, int a, int b, int c, int imm, int target) { return new VmOp(op,a,b,c,imm,target); }
    private static VmOp three(int op, Instruction i) {
        ThreeRegisterInstruction x = (ThreeRegisterInstruction) i;
        return v(op, x.getRegisterA(), x.getRegisterB(), x.getRegisterC(), 0, 0);
    }
    private static VmOp two(int op, Instruction i) {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return v(op, x.getRegisterA(), x.getRegisterA(), x.getRegisterB(), 0, 0);
    }
    private static VmOp literalOp(int op, Instruction i) {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return v(op, x.getRegisterA(), x.getRegisterB(), 0, lit(i), 0);
    }
    private static VmOp oneBranch(int op, Instruction i, String sig, int address,
                                  Map<Integer,Integer> targets) throws IOException {
        return v(op, a(i), 0, 0, 0, branchTarget(sig, i, address, targets));
    }
    private static VmOp twoBranch(int op, Instruction i, String sig, int address,
                                  Map<Integer,Integer> targets) throws IOException {
        TwoRegisterInstruction x = (TwoRegisterInstruction) i;
        return v(op, x.getRegisterA(), x.getRegisterB(), 0, 0,
                branchTarget(sig, i, address, targets));
    }

    private static Method rewriteAsTrampoline(Method method, int methodId, String bridgeClassSig) {
        if ((method.getAccessFlags() & AccessFlags.STATIC.getValue()) != 0
                && method.getParameterTypes().size() == 1
                && "[I".contentEquals(method.getParameterTypes().get(0))) {
            boolean returnsInt = "I".equals(method.getReturnType());
            List<Instruction> code = new ArrayList<>();
            code.add(new ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 1, 2));
            code.add(new ImmutableInstruction31i(Opcode.CONST, 0, methodId));
            ImmutableMethodReference bridge = new ImmutableMethodReference(
                    bridgeClassSig, returnsInt ? "hvai1" : "hvav1",
                    Arrays.asList("I", "[I"), returnsInt ? "I" : "V");
            code.add(new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, 2, bridge));
            if (returnsInt) {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else {
                code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
            }
            return new ImmutableMethod(method.getDefiningClass(), method.getName(),
                    method.getParameters(), method.getReturnType(), method.getAccessFlags(),
                    method.getAnnotations(), method.getHiddenApiRestrictions(),
                    new ImmutableMethodImplementation(3, code, null, null));
        }
        boolean instance = (method.getAccessFlags() & AccessFlags.STATIC.getValue()) == 0;
        int params = method.getParameterTypes().size() + (instance ? 1 : 0);
        String returnType = method.getReturnType().toString();
        boolean hasLongParam = false;
        boolean hasIntParam = false;
        boolean hasFloatParam = false;
        boolean hasDoubleParam = false;
        for (CharSequence type : method.getParameterTypes()) {
            if ("J".contentEquals(type)) hasLongParam = true;
            else if ("F".contentEquals(type)) hasFloatParam = true;
            else if ("D".contentEquals(type)) hasDoubleParam = true;
            else hasIntParam = true;
        }
        boolean floating = hasFloatParam || hasDoubleParam
                || "F".equals(returnType) || "D".equals(returnType);
        boolean doubleKind = hasDoubleParam || "D".equals(returnType);
        boolean widened = !floating && hasIntParam && (hasLongParam || "J".equals(returnType));
        int returnCode = "V".equals(returnType) ? Program.RETURN_VOID
                : isInt32Primitive(returnType) ? Program.RETURN_INT
                : "J".equals(returnType) ? Program.RETURN_LONG
                : "F".equals(returnType) ? Program.RETURN_FLOAT : Program.RETURN_DOUBLE;
        boolean uplift = floating && requiresDoubleBridge(method, returnCode);

        int parameterRegisters = 0;
        List<String> bridgeParams = new ArrayList<>();
        bridgeParams.add("I"); // native VM program id
        if (instance) bridgeParams.add("I"); // receiver placeholder (never an object pointer)
        for (CharSequence type : method.getParameterTypes()) {
            String value = type.toString();
            parameterRegisters += ("J".equals(value) || "D".equals(value)) ? 2 : 1;
            bridgeParams.add(uplift ? "D" : (widened ? "J"
                    : (isInt32Primitive(value) ? "I" : value)));
        }

        String bridgeName;
        if (uplift) {
            bridgeName = ("V".equals(returnType) ? "hvdv" : "hvd") + params;
        } else if (floating) {
            bridgeName = ("V".equals(returnType) ? (doubleKind ? "hvdv" : "hvfv")
                    : (doubleKind ? "hvd" : "hvf")) + params;
        } else if (widened) {
            bridgeName = ("V".equals(returnType) ? "hvjv" : "hvj") + params;
        } else if ("V".equals(returnType)) {
            bridgeName = (hasLongParam ? "hvjv" : "hvv") + params;
        } else if ("J".equals(returnType)) {
            bridgeName = "hvj" + params;
        } else {
            bridgeName = "hvi" + params;
        }
        ImmutableMethodReference bridge = new ImmutableMethodReference(
                bridgeClassSig, bridgeName, bridgeParams,
                "V".equals(returnType) ? "V"
                        : (uplift ? "D" : (widened ? "J"
                        : (isInt32Primitive(returnType) ? "I" : returnType))));
        int callRegisters = (widened || uplift) ? 1 + params * 2
                : 1 + parameterRegisters + (instance ? 1 : 0);

        List<Instruction> code = new ArrayList<>();
        int frame = uplift
                ? 1 + parameterRegisters * 2 + params * 2
                : 1 + parameterRegisters * 2;
        if (widened) frame = Math.max(frame, 1 + params * 2);
        if (instance) frame += 2; // one outgoing receiver placeholder + incoming this
        if (("J".equals(returnType) || "D".equals(returnType) || widened || uplift)
                && frame < 2) frame = 2;
        int incomingBase = frame - parameterRegisters - (instance ? 1 : 0);
        int destination = instance ? 2 : 1;
        int offset = instance ? 1 : 0;
        int temp = 1 + params * 2;
        if (instance) {
            // VM accepts an int zero in place of 'this'. Only instruction subsets
            // which cannot access an object receiver are allowed into this path.
            code.add(new ImmutableInstruction11n(Opcode.CONST_4, 1, 0));
        }
        for (CharSequence type : method.getParameterTypes()) {
            boolean wide = "J".contentEquals(type) || "D".contentEquals(type);
            if (uplift) {
                if (wide) {
                    code.add(new ImmutableInstruction22x(Opcode.MOVE_WIDE_FROM16,
                            destination, incomingBase + offset));
                } else if ("F".contentEquals(type)) {
                    code.add(new ImmutableInstruction22x(Opcode.MOVE_FROM16,
                            temp, incomingBase + offset));
                    code.add(new ImmutableInstruction12x(Opcode.FLOAT_TO_DOUBLE,
                            destination, temp));
                } else {
                    code.add(new ImmutableInstruction22x(Opcode.MOVE_FROM16,
                            temp, incomingBase + offset));
                    code.add(new ImmutableInstruction12x(Opcode.INT_TO_DOUBLE,
                            destination, temp));
                }
                destination += 2;
            } else if (widened) {
                code.add(new ImmutableInstruction12x(
                        wide ? Opcode.MOVE_WIDE : Opcode.INT_TO_LONG,
                        destination, incomingBase + offset));
                destination += 2;
            } else {
                code.add(new ImmutableInstruction22x(
                        wide ? Opcode.MOVE_WIDE_FROM16 : Opcode.MOVE_FROM16,
                        1 + offset, incomingBase + offset));
            }
            offset += wide ? 2 : 1;
        }
        code.add(new ImmutableInstruction31i(Opcode.CONST, 0, methodId));
        code.add(new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0,
                callRegisters, bridge));
        if (uplift) {
            if ("V".equals(returnType)) {
                code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
            } else if ("D".equals(returnType)) {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if ("J".equals(returnType)) {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                code.add(new ImmutableInstruction12x(Opcode.DOUBLE_TO_LONG, 0, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if ("F".equals(returnType)) {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                code.add(new ImmutableInstruction12x(Opcode.DOUBLE_TO_FLOAT, 0, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                code.add(new ImmutableInstruction12x(Opcode.DOUBLE_TO_INT, 0, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            }
        } else if ("J".equals(returnType) || "D".equals(returnType)) {
            code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
            code.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
        } else if (isInt32Primitive(returnType) || "F".equals(returnType)) {
            if (widened) {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                code.add(new ImmutableInstruction12x(Opcode.LONG_TO_INT, 0, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else {
                code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, 0));
                code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            }
        } else {
            code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        }
        // Verifier-compatible Z/B/S/C normalization resides in the short DEX stub.
        // Original Dalvik method body is still absent from the rewritten DEX.
        if (isNarrowPrimitive(returnType)) {
            int finalIndex = code.size() - 1;
            if (finalIndex < 0 || code.get(finalIndex).getOpcode() != Opcode.RETURN) {
                throw new IllegalStateException("invalid narrow VM return trampoline");
            }
            if ("Z".equals(returnType)) {
                code.add(finalIndex, new ImmutableInstruction22b(Opcode.AND_INT_LIT8, 0, 0, 1));
            } else {
                Opcode cast = "B".equals(returnType) ? Opcode.INT_TO_BYTE
                        : "S".equals(returnType) ? Opcode.INT_TO_SHORT : Opcode.INT_TO_CHAR;
                code.add(finalIndex, new ImmutableInstruction12x(cast, 0, 0));
            }
        }
        return new ImmutableMethod(method.getDefiningClass(), method.getName(), method.getParameters(),
                method.getReturnType(), method.getAccessFlags(), method.getAnnotations(),
                method.getHiddenApiRestrictions(),
                new ImmutableMethodImplementation(frame, code, null, null));
    }
}
