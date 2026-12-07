package com.parallax.parallax.vm;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Explicit intermediate representation for ParallaxDPT virtualization.
 *
 * <p>The wire format stays byte-for-byte compatible with the existing classic and VM4
 * loaders. IR is the compiler's canonical form: every transformation is validated here
 * before it can be encoded, and {@link Interpreter} provides a deterministic reference
 * implementation used by semantic-equivalence tests.</p>
 *
 * <p>Only static primitive int/void methods are in scope. Reference, object-lifecycle and
 * array semantics are deliberately outside the supported subset; attempting to virtualize
 * them is a validation error, never a silent fallback.</p>
 */
public final class VmIr {

    private VmIr() {
    }

    /** Numeric values MUST stay in sync with the native VM enums. */
    public enum Op {
        NOP(0), CONST(1), MOVE(2), NEG(3), NOT(4), BYTE(5), CHAR(6), SHORT(7),
        ADD(10), SUB(11), MUL(12), DIV(13), REM(14), AND(15), OR(16), XOR(17),
        SHL(18), SHR(19), USHR(20),
        ADD_LIT(21), RSUB_LIT(22), MUL_LIT(23), DIV_LIT(24), REM_LIT(25),
        AND_LIT(26), OR_LIT(27), XOR_LIT(28), SHL_LIT(29), SHR_LIT(30), USHR_LIT(31),
        GOTO(40), IF_EQZ(41), IF_NEZ(42), IF_LTZ(43), IF_GEZ(44), IF_GTZ(45), IF_LEZ(46),
        IF_EQ(47), IF_NE(48), IF_LT(49), IF_GE(50), IF_GT(51), IF_LE(52),
        RETURN(60), RETURN_VOID(61);

        private final int code;

        Op(int code) {
            this.code = code;
        }

        public int code() {
            return code;
        }

        public static Op of(int code) {
            for (Op op : values()) {
                if (op.code == code) return op;
            }
            throw new ValidationException("unknown opcode " + code);
        }

        public boolean isBranch() {
            return this == GOTO || (code >= IF_EQZ.code && code <= IF_LE.code);
        }

        public boolean isLiteral() {
            return code >= ADD_LIT.code && code <= USHR_LIT.code;
        }

        public boolean isReturn() {
            return this == RETURN || this == RETURN_VOID;
        }

        public int registerOperands() {
            switch (this) {
                case NOP: case GOTO: case RETURN_VOID:
                    return 0;
                case CONST: case RETURN:
                case IF_EQZ: case IF_NEZ: case IF_LTZ: case IF_GEZ: case IF_GTZ: case IF_LEZ:
                    return 1;
                case MOVE: case NEG: case NOT: case BYTE: case CHAR: case SHORT:
                case ADD_LIT: case RSUB_LIT: case MUL_LIT: case DIV_LIT: case REM_LIT:
                case AND_LIT: case OR_LIT: case XOR_LIT: case SHL_LIT: case SHR_LIT: case USHR_LIT:
                case IF_EQ: case IF_NE: case IF_LT: case IF_GE: case IF_GT: case IF_LE:
                    return 2;
                default:
                    return 3;
            }
        }
    }

    public static final class Instruction {
        private final Op op;
        private final int a, b, c, imm, target;
        private final int sourceOrdinal;

        public Instruction(Op op, int a, int b, int c, int imm, int target, int sourceOrdinal) {
            this.op = op;
            this.a = a;
            this.b = b;
            this.c = c;
            this.imm = imm;
            this.target = target;
            this.sourceOrdinal = sourceOrdinal;
        }

        public Op op() { return op; }
        public int a() { return a; }
        public int b() { return b; }
        public int c() { return c; }
        public int imm() { return imm; }
        public int target() { return target; }
        public int sourceOrdinal() { return sourceOrdinal; }
    }

    public static final class Program {
        private final int id;
        private final int registers;
        private final int parameters;
        private final boolean returnsValue;
        private final List<Instruction> instructions;

        public Program(int id, int registers, int parameters, boolean returnsValue,
                       List<Instruction> instructions) {
            this.id = id;
            this.registers = registers;
            this.parameters = parameters;
            this.returnsValue = returnsValue;
            this.instructions = Collections.unmodifiableList(new ArrayList<>(instructions));
        }

        public int id() { return id; }
        public int registers() { return registers; }
        public int parameters() { return parameters; }
        public boolean returnsValue() { return returnsValue; }
        public List<Instruction> instructions() { return instructions; }
    }

    public static final class ValidationException extends IllegalArgumentException {
        public ValidationException(String message) {
            super(message);
        }
    }

    public static final class ExecutionException extends RuntimeException {
        public ExecutionException(String message) {
            super(message);
        }
    }

    /** Strict, deterministic validation. Throws on any unsafe or unsupported IR. */
    public static final class Validator {
        private Validator() {
        }

        public static void validate(Program program) {
            if (program == null) throw new ValidationException("program is null");
            if (program.id() <= 0) throw new ValidationException("program id must be positive");
            if (program.registers() < 1 || program.registers() > 255) {
                throw new ValidationException("register count outside 1..255");
            }
            if (program.parameters() < 0 || program.parameters() > 4
                    || program.parameters() > program.registers()) {
                throw new ValidationException("invalid parameter count");
            }
            List<Instruction> code = program.instructions();
            if (code.isEmpty() || code.size() > 65536) {
                throw new ValidationException("instruction count outside 1..65536");
            }

            boolean terminalFound = false;
            for (int index = 0; index < code.size(); index++) {
                Instruction in = code.get(index);
                if (in == null || in.op() == null) {
                    throw new ValidationException("instruction " + index + " is null");
                }
                Op op = in.op();
                int required = op.registerOperands();
                checkRegister(program, in.a(), "a", op, index, required >= 1);
                checkRegister(program, in.b(), "b", op, index, required >= 2);
                checkRegister(program, in.c(), "c", op, index, required >= 3);
                if (op.isBranch()) {
                    if (in.target() < 0 || in.target() >= code.size()) {
                        throw new ValidationException("branch target out of range at " + index);
                    }
                } else if (in.target() != 0) {
                    throw new ValidationException("non-branch instruction carries a target at " + index);
                }
                if (!op.isLiteral() && in.imm() != 0 && op != Op.CONST) {
                    throw new ValidationException("unexpected literal at " + index);
                }
                if (op.isReturn()) {
                    if (op == Op.RETURN && !program.returnsValue()) {
                        throw new ValidationException("void program returns a value at " + index);
                    }
                    if (op == Op.RETURN_VOID && program.returnsValue()) {
                        throw new ValidationException("value program returns void at " + index);
                    }
                    terminalFound = true;
                }
            }
            if (!terminalFound) {
                throw new ValidationException("program has no reachable return contract");
            }
        }

        private static void checkRegister(Program program, int value, String name,
                                          Op op, int index, boolean required) {
            if (!required && value != 0) {
                throw new ValidationException("unused register operand " + name + " at " + index);
            }
            if (required && (value < 0 || value >= program.registers())) {
                throw new ValidationException("register " + name + " out of range at " + index);
            }
        }
    }

    /**
     * Reference interpreter with the exact arithmetic, branch and exception semantics of
     * both native runtimes. Used for differential tests; never shipped inside the shell.
     */
    public static final class Interpreter {
        private Interpreter() {
        }

        public static Integer execute(Program program, int[] args) {
            Validator.validate(program);
            if (args == null || args.length != program.parameters()) {
                throw new ExecutionException("argument count mismatch");
            }
            int[] registers = new int[program.registers()];
            int base = program.registers() - program.parameters();
            System.arraycopy(args, 0, registers, base, args.length);

            int pc = 0;
            int steps = 0;
            int limit = Math.max(4096, program.instructions().size() * 256);
            while (pc >= 0 && pc < program.instructions().size() && steps++ < limit) {
                Instruction in = program.instructions().get(pc);
                int a = in.a(), b = in.b(), c = in.c(), imm = in.imm();
                switch (in.op()) {
                    case NOP: pc++; break;
                    case CONST: registers[a] = imm; pc++; break;
                    case MOVE: registers[a] = registers[b]; pc++; break;
                    case NEG: registers[a] = (int) (0L - Integer.toUnsignedLong(registers[b])); pc++; break;
                    case NOT: registers[a] = ~registers[b]; pc++; break;
                    case BYTE: registers[a] = (byte) registers[b]; pc++; break;
                    case CHAR: registers[a] = (char) registers[b]; pc++; break;
                    case SHORT: registers[a] = (short) registers[b]; pc++; break;
                    case ADD: registers[a] = registers[b] + registers[c]; pc++; break;
                    case SUB: registers[a] = registers[b] - registers[c]; pc++; break;
                    case MUL: registers[a] = registers[b] * registers[c]; pc++; break;
                    case DIV: registers[a] = divide(registers[b], registers[c]); pc++; break;
                    case REM: registers[a] = remainder(registers[b], registers[c]); pc++; break;
                    case AND: registers[a] = registers[b] & registers[c]; pc++; break;
                    case OR: registers[a] = registers[b] | registers[c]; pc++; break;
                    case XOR: registers[a] = registers[b] ^ registers[c]; pc++; break;
                    case SHL: registers[a] = registers[b] << (registers[c] & 31); pc++; break;
                    case SHR: registers[a] = registers[b] >> (registers[c] & 31); pc++; break;
                    case USHR: registers[a] = registers[b] >>> (registers[c] & 31); pc++; break;
                    case ADD_LIT: registers[a] = registers[b] + imm; pc++; break;
                    case RSUB_LIT: registers[a] = imm - registers[b]; pc++; break;
                    case MUL_LIT: registers[a] = registers[b] * imm; pc++; break;
                    case DIV_LIT: registers[a] = divide(registers[b], imm); pc++; break;
                    case REM_LIT: registers[a] = remainder(registers[b], imm); pc++; break;
                    case AND_LIT: registers[a] = registers[b] & imm; pc++; break;
                    case OR_LIT: registers[a] = registers[b] | imm; pc++; break;
                    case XOR_LIT: registers[a] = registers[b] ^ imm; pc++; break;
                    case SHL_LIT: registers[a] = registers[b] << (imm & 31); pc++; break;
                    case SHR_LIT: registers[a] = registers[b] >> (imm & 31); pc++; break;
                    case USHR_LIT: registers[a] = registers[b] >>> (imm & 31); pc++; break;
                    case GOTO: pc = in.target(); break;
                    case IF_EQZ: pc = registers[a] == 0 ? in.target() : pc + 1; break;
                    case IF_NEZ: pc = registers[a] != 0 ? in.target() : pc + 1; break;
                    case IF_LTZ: pc = registers[a] < 0 ? in.target() : pc + 1; break;
                    case IF_GEZ: pc = registers[a] >= 0 ? in.target() : pc + 1; break;
                    case IF_GTZ: pc = registers[a] > 0 ? in.target() : pc + 1; break;
                    case IF_LEZ: pc = registers[a] <= 0 ? in.target() : pc + 1; break;
                    case IF_EQ: pc = registers[a] == registers[b] ? in.target() : pc + 1; break;
                    case IF_NE: pc = registers[a] != registers[b] ? in.target() : pc + 1; break;
                    case IF_LT: pc = registers[a] < registers[b] ? in.target() : pc + 1; break;
                    case IF_GE: pc = registers[a] >= registers[b] ? in.target() : pc + 1; break;
                    case IF_GT: pc = registers[a] > registers[b] ? in.target() : pc + 1; break;
                    case IF_LE: pc = registers[a] <= registers[b] ? in.target() : pc + 1; break;
                    case RETURN: return registers[a];
                    case RETURN_VOID: return null;
                    default: throw new ExecutionException("unsupported opcode at " + pc);
                }
            }
            throw new ExecutionException("VM step limit exceeded");
        }

        private static int divide(int lhs, int rhs) {
            if (rhs == 0) throw new ArithmeticException("/ by zero");
            return lhs == Integer.MIN_VALUE && rhs == -1 ? Integer.MIN_VALUE : lhs / rhs;
        }

        private static int remainder(int lhs, int rhs) {
            if (rhs == 0) throw new ArithmeticException("/ by zero");
            return lhs == Integer.MIN_VALUE && rhs == -1 ? 0 : lhs % rhs;
        }
    }

    /** Helpful for diagnostics without exposing native opcode numbers to callers. */
    public static String describe(Program program) {
        StringBuilder out = new StringBuilder();
        for (Instruction in : program.instructions()) {
            out.append(String.format(Locale.US, "%3d %-12s a=%d b=%d c=%d imm=%d target=%d%n",
                    in.sourceOrdinal(), in.op().name(), in.a(), in.b(), in.c(), in.imm(), in.target()));
        }
        return out.toString();
    }

    /** Opcodes the v1/v4 compiler is allowed to emit, as a stable set for tooling. */
    public static final Set<Op> SUPPORTED_OPS = Collections.unmodifiableSet(
            EnumSet.allOf(Op.class));
}
