package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;

public class InstanceVmTransformationTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private static final String SIGNATURE = "Lsample/NativeMath;->sum(II)I";

    private Method method(int flags, String returnType) {
        List<ImmutableMethodParameter> params = Arrays.asList(
            new ImmutableMethodParameter("I", null, null),
            new ImmutableMethodParameter("I", null, null));
        // v1 is 'this', v2 and v3 are primitive arguments. No opcode touches 'this'.
        return new ImmutableMethod("Lsample/NativeMath;", "sum", params, returnType,
                flags, null, null,
                new ImmutableMethodImplementation(4, Arrays.asList(
                    new ImmutableInstruction23x(Opcode.ADD_INT, 0, 2, 3),
                    new ImmutableInstruction11x(Opcode.RETURN, 0)), null, null));
    }

    @Test public void intInstanceCompilesUsingUnusedReceiverPlaceholder() throws Exception {
        HighValueVmTransformer.Program program = HighValueVmTransformer.compile(
            101, SIGNATURE, method(AccessFlags.PUBLIC.getValue(), "I"));
        assertEquals(3, program.parameterCount);
        assertEquals(3, program.parameterRegisters);
        assertEquals(0, program.parameterTypes);
        assertEquals(2, program.ops.size());
        assertEquals(HighValueVmTransformer.OP_ADD, program.ops.get(0).opcode);
    }

    @Test public void convertedMethodContainsOnlyVmCallAndNoOriginalAddInt() throws Exception {
        Method source = method(AccessFlags.PUBLIC.getValue(), "I");
        ImmutableClassDef def = new ImmutableClassDef("Lsample/NativeMath;",
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, Collections.emptyList(),
                Collections.singletonList(source));
        File original = folder.newFile("classes.dex");
        File converted = folder.newFile("converted.dex");
        DexFileFactory.writeDexFile(original.getAbsolutePath(), new ImmutableDexFile(
                Opcodes.getDefault(), Collections.singletonList(def)));
        HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                original, converted,
                Collections.singletonList(new HighValueVmTransformer.Rule(SIGNATURE)),
                109, "LParallax/Enc/CrackWarTeamMC;");
        assertEquals(1, result.getPrograms().size());
        boolean sawBridge = false, sawDummy = false;
        for (ClassDef klass : DexFileFactory.loadDexFile(converted, Opcodes.getDefault()).getClasses()) {
            for (Method method : klass.getMethods()) {
                assertEquals(0, method.getAccessFlags() & AccessFlags.STATIC.getValue());
                for (Instruction insn : method.getImplementation().getInstructions()) {
                    assertNotEquals(Opcode.ADD_INT, insn.getOpcode());
                    if (insn.getOpcode() == Opcode.CONST_4 && insn instanceof NarrowLiteralInstruction
                            && ((NarrowLiteralInstruction) insn).getNarrowLiteral() == 0) sawDummy = true;
                    if (insn.getOpcode() == Opcode.INVOKE_STATIC_RANGE
                            && insn instanceof ReferenceInstruction) {
                        Object reference = ((ReferenceInstruction) insn).getReference();
                        if (reference instanceof MethodReference) {
                            MethodReference target = (MethodReference) reference;
                            sawBridge |= "hvi3".equals(target.getName());
                        }
                    }
                }
            }
        }
        assertTrue(sawBridge);
        assertTrue(sawDummy);
    }

    @Test public void autoSelectorIncludesShortPureInstanceMethodsInFullMode() throws Exception {
        Method source = method(AccessFlags.PUBLIC.getValue(), "I");
        ImmutableClassDef def = new ImmutableClassDef("Lsample/NativeMath;",
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, Collections.emptyList(),
                Collections.singletonList(source));
        File dex = folder.newFile("selector.dex");
        DexFileFactory.writeDexFile(dex.getAbsolutePath(), new ImmutableDexFile(
                Opcodes.getDefault(), Collections.singletonList(def)));
        AutomaticVmSelector.Selection full = AutomaticVmSelector.select(Collections.singletonList(dex), true);
        assertEquals(1, full.getSelectedCount());
    }

    @Test(expected = java.io.IOException.class)
    public void objectReturnIsRejectedForInstanceVm() throws Exception {
        HighValueVmTransformer.compile(1, "Lsample/NativeMath;->sum(II)Ljava/lang/Object;",
            method(AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;"));
    }
}
