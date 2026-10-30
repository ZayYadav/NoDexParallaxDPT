package com.parallax.parallax.dex;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reference-typed VM program used by the Stage-3 native interpreter.
 *
 * This tier is deliberately isolated from the legacy PVM2/PVM4 runtimes: it has its own
 * asset (assets/Parallax.vmr), payload magic (PVM5/PVR5), constant pools and opcode space.
 * A method routed here has its original Dalvik body replaced with a {@code hvu(...)}
 * trampoline before the normal DPT hollowing pass, so the body never reaches the DEX or
 * the method vault.
 */
public final class RefVmProgram {
    public static final int RET_VOID = 0;
    public static final int RET_INT = 1;
    public static final int RET_LONG = 2;
    public static final int RET_FLOAT = 3;
    public static final int RET_DOUBLE = 4;
    public static final int RET_REF = 5;

    public static final int K_INT = 0;
    public static final int K_LONG = 1;
    public static final int K_FLOAT = 2;
    public static final int K_DOUBLE = 3;
    public static final int K_REF = 4;

    // Keep in sync with shell/src/main/cpp/parallax_vm_ref.cpp.
    public static final int R_NOP = 0;
    public static final int R_MOVE = 1;
    public static final int R_MOVE_WIDE = 2;
    public static final int R_MOVE_OBJECT = 3;
    public static final int R_CONST = 4;
    public static final int R_CONST_WIDE = 5;
    public static final int R_CONST_STRING = 6;
    public static final int R_CONST_CLASS = 7;
    public static final int R_RETURN_VOID = 8;
    public static final int R_RETURN = 9;
    public static final int R_RETURN_WIDE = 10;
    public static final int R_RETURN_OBJECT = 11;
    public static final int R_MOVE_RESULT = 12;
    public static final int R_MOVE_RESULT_WIDE = 13;
    public static final int R_MOVE_RESULT_OBJECT = 14;
    public static final int R_MONITOR_ENTER = 15;
    public static final int R_MONITOR_EXIT = 16;
    public static final int R_THROW = 17;
    public static final int R_NEG = 20;
    public static final int R_NOT = 21;
    public static final int R_INT_TO_BYTE = 22;
    public static final int R_INT_TO_CHAR = 23;
    public static final int R_INT_TO_SHORT = 24;
    public static final int R_ADD = 30;
    public static final int R_SUB = 31;
    public static final int R_MUL = 32;
    public static final int R_DIV = 33;
    public static final int R_REM = 34;
    public static final int R_AND = 35;
    public static final int R_OR = 36;
    public static final int R_XOR = 37;
    public static final int R_SHL = 38;
    public static final int R_SHR = 39;
    public static final int R_USHR = 40;
    public static final int R_ADD_LIT = 41;
    public static final int R_RSUB_LIT = 42;
    public static final int R_MUL_LIT = 43;
    public static final int R_DIV_LIT = 44;
    public static final int R_REM_LIT = 45;
    public static final int R_AND_LIT = 46;
    public static final int R_OR_LIT = 47;
    public static final int R_XOR_LIT = 48;
    public static final int R_SHL_LIT = 49;
    public static final int R_SHR_LIT = 50;
    public static final int R_USHR_LIT = 51;
    public static final int R_NEG_LONG = 60;
    public static final int R_NOT_LONG = 61;
    public static final int R_ADD_LONG = 62;
    public static final int R_SUB_LONG = 63;
    public static final int R_MUL_LONG = 64;
    public static final int R_DIV_LONG = 65;
    public static final int R_REM_LONG = 66;
    public static final int R_AND_LONG = 67;
    public static final int R_OR_LONG = 68;
    public static final int R_XOR_LONG = 69;
    public static final int R_SHL_LONG = 70;
    public static final int R_SHR_LONG = 71;
    public static final int R_USHR_LONG = 72;
    public static final int R_CMP_LONG = 73;
    public static final int R_INT_TO_LONG = 74;
    public static final int R_LONG_TO_INT = 75;
    public static final int R_NEG_FLOAT = 80;
    public static final int R_ADD_FLOAT = 81;
    public static final int R_SUB_FLOAT = 82;
    public static final int R_MUL_FLOAT = 83;
    public static final int R_DIV_FLOAT = 84;
    public static final int R_REM_FLOAT = 85;
    public static final int R_CMPL_FLOAT = 86;
    public static final int R_CMPG_FLOAT = 87;
    public static final int R_INT_TO_FLOAT = 88;
    public static final int R_LONG_TO_FLOAT = 89;
    public static final int R_FLOAT_TO_INT = 90;
    public static final int R_FLOAT_TO_LONG = 91;
    public static final int R_FLOAT_TO_DOUBLE = 92;
    public static final int R_NEG_DOUBLE = 100;
    public static final int R_ADD_DOUBLE = 101;
    public static final int R_SUB_DOUBLE = 102;
    public static final int R_MUL_DOUBLE = 103;
    public static final int R_DIV_DOUBLE = 104;
    public static final int R_REM_DOUBLE = 105;
    public static final int R_CMPL_DOUBLE = 106;
    public static final int R_CMPG_DOUBLE = 107;
    public static final int R_INT_TO_DOUBLE = 108;
    public static final int R_LONG_TO_DOUBLE = 109;
    public static final int R_DOUBLE_TO_INT = 110;
    public static final int R_DOUBLE_TO_LONG = 111;
    public static final int R_DOUBLE_TO_FLOAT = 112;
    public static final int R_GOTO = 120;
    public static final int R_IF_EQZ = 121;
    public static final int R_IF_NEZ = 122;
    public static final int R_IF_LTZ = 123;
    public static final int R_IF_GEZ = 124;
    public static final int R_IF_GTZ = 125;
    public static final int R_IF_LEZ = 126;
    public static final int R_IF_EQ = 127;
    public static final int R_IF_NE = 128;
    public static final int R_IF_LT = 129;
    public static final int R_IF_GE = 130;
    public static final int R_IF_GT = 131;
    public static final int R_IF_LE = 132;
    public static final int R_CHECK_CAST = 140;
    public static final int R_INSTANCE_OF = 141;
    public static final int R_NEW_INSTANCE = 142;
    public static final int R_NEW_ARRAY = 143;
    public static final int R_ARRAY_LENGTH = 144;
    public static final int R_AGET = 145;
    public static final int R_APUT = 146;
    public static final int R_IGET = 147;
    public static final int R_IPUT = 148;
    public static final int R_SGET = 149;
    public static final int R_SPUT = 150;
    public static final int R_INVOKE_STATIC = 151;
    public static final int R_INVOKE_DIRECT = 152;
    public static final int R_INVOKE_VIRTUAL = 153;
    public static final int R_INVOKE_SUPER = 154;
    public static final int R_INVOKE_INTERFACE = 155;
    public static final int R_INVOKE_STATIC_RANGE = 156;
    public static final int R_INVOKE_DIRECT_RANGE = 157;
    public static final int R_INVOKE_VIRTUAL_RANGE = 158;
    public static final int R_INVOKE_SUPER_RANGE = 159;
    public static final int R_INVOKE_INTERFACE_RANGE = 160;

    static final int OP_BYTES = 16;
    static final int MAX_REGISTERS = 255;
    static final int MAX_OPS = 65536;

    public static final class Op {
        final int opcode, a, b, c, d, e, imm, target;
        Op(int opcode, int a, int b, int c, int d, int e, int imm, int target) {
            this.opcode = opcode; this.a = a; this.b = b; this.c = c;
            this.d = d; this.e = e; this.imm = imm; this.target = target;
        }
    }

    public static final class FieldRef {
        final String cls, name, type;
        FieldRef(String cls, String name, String type) {
            this.cls = cls; this.name = name; this.type = type;
        }
        String key() { return cls + "->" + name + ":" + type; }
    }

    public static final class MethodRef {
        final String cls, name, params, ret;
        MethodRef(String cls, String name, String params, String ret) {
            this.cls = cls; this.name = name; this.params = params; this.ret = ret;
        }
        String key() { return cls + "->" + name + "(" + params + ")" + ret; }
    }

    public static final class Pools {
        final List<String> strings = new ArrayList<>();
        final List<String> types = new ArrayList<>();
        final List<FieldRef> fields = new ArrayList<>();
        final List<MethodRef> methods = new ArrayList<>();
        private final Map<String, Integer> stringIndex = new LinkedHashMap<>();
        private final Map<String, Integer> typeIndex = new LinkedHashMap<>();
        private final Map<String, Integer> fieldIndex = new LinkedHashMap<>();
        private final Map<String, Integer> methodIndex = new LinkedHashMap<>();

        int string(String value) {
            Integer at = stringIndex.get(value);
            if (at != null) return at;
            int index = strings.size();
            strings.add(value);
            stringIndex.put(value, index);
            return index;
        }

        int type(String descriptor) {
            Integer at = typeIndex.get(descriptor);
            if (at != null) return at;
            int index = types.size();
            types.add(descriptor);
            typeIndex.put(descriptor, index);
            return index;
        }

        int field(String cls, String name, String type) {
            String key = cls + "->" + name + ":" + type;
            Integer at = fieldIndex.get(key);
            if (at != null) return at;
            int index = fields.size();
            fields.add(new FieldRef(cls, name, type));
            fieldIndex.put(key, index);
            return index;
        }

        int method(String cls, String name, String params, String ret) {
            String key = cls + "->" + name + "(" + params + ")" + ret;
            Integer at = methodIndex.get(key);
            if (at != null) return at;
            int index = methods.size();
            methods.add(new MethodRef(cls, name, params, ret));
            methodIndex.put(key, index);
            return index;
        }
    }

    final int id;
    final int registers;
    final boolean instance;
    final int returnType;
    final int[] paramKinds;
    final int parameterRegisters;
    final String signature;
    final Pools pools;
    final List<Op> ops;

    RefVmProgram(int id, int registers, boolean instance, int returnType,
                 int[] paramKinds, int parameterRegisters, String signature,
                 Pools pools, List<Op> ops) {
        this.id = id;
        this.registers = registers;
        this.instance = instance;
        this.returnType = returnType;
        this.paramKinds = paramKinds;
        this.parameterRegisters = parameterRegisters;
        this.signature = signature;
        this.pools = pools;
        this.ops = ops;
    }

    public String getSignature() { return signature; }

    static Op op(int opcode, int a, int b, int c, int d, int e, int imm, int target) {
        return new Op(opcode, a, b, c, d, e, imm, target);
    }

    static boolean isReference(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) return false;
        char first = descriptor.charAt(0);
        return first == 'L' || first == '[';
    }

    static int kindOf(String descriptor) {
        if ("J".equals(descriptor)) return K_LONG;
        if ("F".equals(descriptor)) return K_FLOAT;
        if ("D".equals(descriptor)) return K_DOUBLE;
        if (isReference(descriptor)) return K_REF;
        return K_INT;
    }

    static int returnTypeOf(String descriptor) {
        if ("V".equals(descriptor)) return RET_VOID;
        if ("J".equals(descriptor)) return RET_LONG;
        if ("F".equals(descriptor)) return RET_FLOAT;
        if ("D".equals(descriptor)) return RET_DOUBLE;
        if (isReference(descriptor)) return RET_REF;
        return RET_INT;
    }

    static List<String> splitParams(String params) {
        List<String> out = new ArrayList<>();
        int i = 0;
        while (i < params.length()) {
            int start = i;
            while (params.charAt(i) == '[') i++;
            if (params.charAt(i) == 'L') {
                int end = params.indexOf(';', i);
                if (end < 0) break;
                i = end + 1;
            } else {
                i++;
            }
            out.add(params.substring(start, i));
        }
        return out;
    }
}
