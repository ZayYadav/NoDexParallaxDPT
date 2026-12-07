package com.parallax.parallax.vm;

import org.junit.Assert;
import org.junit.Test;

import java.util.List;
import java.util.Random;

/** Reference semantics and strict validation for the explicit VM IR. */
public class VmIrTest {

    private static VmIr.Program program(List<VmIr.Instruction> code, int registers,
                                       int parameters, boolean returnsValue) {
        return new VmIr.Program(1, registers, parameters, returnsValue, code);
    }

    private static VmIr.Instruction i(VmIr.Op op, int a, int b, int c, int imm, int target) {
        return new VmIr.Instruction(op, a, b, c, imm, target, 0);
    }

    @Test
    public void validatorRejectsUnsafePrograms() {
        assertRejected(program(List.of(i(VmIr.Op.CONST, 4, 0, 0, 1, 0),
                i(VmIr.Op.RETURN, 0, 0, 0, 0, 0)), 4, 1, true));
        assertRejected(program(List.of(i(VmIr.Op.GOTO, 0, 0, 0, 0, 9),
                i(VmIr.Op.RETURN_VOID, 0, 0, 0, 0, 0)), 1, 0, false));
        assertRejected(program(List.of(i(VmIr.Op.NOP, 0, 0, 0, 0, 0)), 1, 0, false));
        assertRejected(program(List.of(i(VmIr.Op.RETURN, 0, 0, 0, 0, 0)), 1, 0, false));
        assertRejected(program(List.of(i(VmIr.Op.CONST, 0, 0, 0, 1, 0),
                i(VmIr.Op.ADD, 0, 0, 0, 0, 0),
                i(VmIr.Op.RETURN_VOID, 0, 0, 0, 0, 0)), 2, 0, true));
    }

    @Test
    public void interpreterMatchesJavaArithmeticEdgeCases() {
        VmIr.Program div = program(List.of(
                i(VmIr.Op.DIV, 0, 0, 1, 0, 0),
                i(VmIr.Op.RETURN, 0, 0, 0, 0, 0)), 2, 2, true);
        Assert.assertEquals(Integer.MIN_VALUE,
                VmIr.Interpreter.execute(div, new int[] {Integer.MIN_VALUE, -1}).intValue());
        try {
            VmIr.Interpreter.execute(div, new int[] {7, 0});
            Assert.fail("division by zero must throw");
        } catch (ArithmeticException expected) {
            // required behavior
        }

        VmIr.Program shifts = program(List.of(
                i(VmIr.Op.SHL, 0, 0, 1, 0, 0),
                i(VmIr.Op.USHR, 0, 0, 1, 0, 0),
                i(VmIr.Op.RETURN, 0, 0, 0, 0, 0)), 2, 2, true);
        Assert.assertEquals((-1 << 3) >>> 3,
                VmIr.Interpreter.execute(shifts, new int[] {-1, 3}).intValue());
    }

    @Test
    public void propertyTestRandomProgramsMatchDirectJavaEvaluation() {
        Random random = new Random(0x504152414c4c4148L);
        for (int iteration = 0; iteration < 500; iteration++) {
            int x = random.nextInt();
            int y = random.nextInt();
            int literal = random.nextInt();
            // Parameters live in the high registers, exactly where the native VM places them.
            VmIr.Program p = program(List.of(
                    i(VmIr.Op.CONST, 2, 0, 0, literal, 0),
                    i(VmIr.Op.ADD, 1, 3, 2, 0, 0),
                    i(VmIr.Op.XOR, 1, 1, 4, 0, 0),
                    i(VmIr.Op.IF_EQZ, 1, 0, 0, 0, 6),
                    i(VmIr.Op.MUL, 1, 1, 4, 0, 0),
                    i(VmIr.Op.GOTO, 0, 0, 0, 0, 7),
                    i(VmIr.Op.CONST, 1, 0, 0, -1, 0),
                    i(VmIr.Op.RETURN, 1, 0, 0, 0, 0)), 5, 2, true);

            int t = x + literal;
            t = t ^ y;
            int expected = (t == 0) ? -1 : t * y;
            Assert.assertEquals("iteration " + iteration, expected,
                    VmIr.Interpreter.execute(p, new int[] {x, y}).intValue());
        }
    }

    @Test
    public void voidProgramsReturnNull() {
        VmIr.Program p = program(List.of(i(VmIr.Op.RETURN_VOID, 0, 0, 0, 0, 0)), 1, 0, false);
        Assert.assertNull(VmIr.Interpreter.execute(p, new int[0]));
    }

    private static void assertRejected(VmIr.Program p) {
        try {
            VmIr.Validator.validate(p);
            Assert.fail("unsafe IR must be rejected");
        } catch (VmIr.ValidationException expected) {
            // required behavior
        }
    }
}
