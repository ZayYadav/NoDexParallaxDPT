package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.instruction.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class VmSwitchLoweringTest {
    private Method make(boolean packed) {
        // const@0, switch@1..3, return@4, nop@5, payload@6.
        ImmutableSwitchElement arm = new ImmutableSwitchElement(1, 3);
        return new ImmutableMethod("Lsample/Switch;", packed ? "packed" : "sparse",
                Collections.emptyList(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, new ImmutableMethodImplementation(1, Arrays.asList(
                    new ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                    new ImmutableInstruction31t(
                            packed ? Opcode.PACKED_SWITCH : Opcode.SPARSE_SWITCH, 0, 5),
                    new ImmutableInstruction11x(Opcode.RETURN, 0),
                    new ImmutableInstruction10x(Opcode.NOP),
                    packed ? new ImmutablePackedSwitchPayload(Collections.singletonList(arm))
                            : new ImmutableSparseSwitchPayload(Collections.singletonList(arm))
                ), null, null));
    }

    @Test public void packedSwitchBecomesNativeCompare() throws Exception {
        HighValueVmTransformer.Program p = HighValueVmTransformer.compile(
                2, "Lsample/Switch;->packed()I", make(true));
        assertEquals(2, p.registerCount);
        assertEquals(5, p.ops.size());
        assertEquals(HighValueVmTransformer.OP_CONST, p.ops.get(1).opcode);
        assertEquals(HighValueVmTransformer.OP_IF_EQ, p.ops.get(2).opcode);
        assertEquals(3, p.ops.get(2).target);
        assertEquals(HighValueVmTransformer.OP_RETURN, p.ops.get(3).opcode);
    }

    @Test public void sparseSwitchAlsoUsesNativeCompare() throws Exception {
        HighValueVmTransformer.Program p = HighValueVmTransformer.compile(
                3, "Lsample/Switch;->sparse()I", make(false));
        assertEquals(2, p.registerCount);
        assertEquals(HighValueVmTransformer.OP_IF_EQ, p.ops.get(2).opcode);
        assertEquals(3, p.ops.get(2).target);
    }
}
