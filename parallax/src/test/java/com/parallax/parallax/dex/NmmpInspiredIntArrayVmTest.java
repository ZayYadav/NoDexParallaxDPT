package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;

public class NmmpInspiredIntArrayVmTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private static final String CLASS = "Lsample/IntArrayVm;";

    private Method method(String name, String param, String result,
                          List<Instruction> body) {
        return new ImmutableMethod(CLASS, name,
                Collections.singletonList(new ImmutableMethodParameter(param, null, null)),
                result, AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, new ImmutableMethodImplementation(3, body, null, null));
    }

    private static String signature(Method m) {
        return CLASS + "->" + m.getName() + "(" + m.getParameterTypes().get(0)
                + ")" + m.getReturnType();
    }

    private File dex(Method m) throws Exception {
        File out = folder.newFile(m.getName() + ".dex");
        ImmutableClassDef klass = new ImmutableClassDef(CLASS,
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, Collections.emptyList(),
                Collections.singletonList(m));
        DexFileFactory.writeDexFile(out.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), Collections.singletonList(klass)));
        return out;
    }

    @Test public void agetAndArrayLengthBecomeNativeVmOps() throws Exception {
        Method m = method("head", "[I", "I", Arrays.asList(
                new ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                new ImmutableInstruction12x(Opcode.ARRAY_LENGTH, 1, 2),
                new ImmutableInstruction23x(Opcode.AGET, 1, 2, 0),
                new ImmutableInstruction11x(Opcode.RETURN, 1)));
        HighValueVmTransformer.Program p = HighValueVmTransformer.compile(12, signature(m), m);
        assertEquals(1, p.parameterCount);
        assertEquals(1, p.parameterRegisters);
        assertEquals(HighValueVmTransformer.Program.RETURN_INT, p.returnType);
        assertEquals(HighValueVmTransformer.OP_ARRAY_LENGTH, p.ops.get(1).opcode);
        assertEquals(HighValueVmTransformer.OP_AGET_INT, p.ops.get(2).opcode);

        File source = dex(m);
        File converted = folder.newFile("rewritten.dex");
        HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                source, converted,
                Collections.singletonList(new HighValueVmTransformer.Rule(signature(m))),
                12, "LParallax/Enc/CrackWarTeamMC;");
        assertEquals(1, result.getPrograms().size());
        boolean nativeBridge = false, objectMove = false;
        for (ClassDef cl : DexFileFactory.loadDexFile(converted, Opcodes.getDefault()).getClasses()) {
            for (Method rewritten : cl.getMethods()) {
                assertEquals("[I", rewritten.getParameterTypes().get(0).toString());
                for (Instruction i : rewritten.getImplementation().getInstructions()) {
                    assertNotEquals(Opcode.AGET, i.getOpcode());
                    assertNotEquals(Opcode.ARRAY_LENGTH, i.getOpcode());
                    objectMove |= i.getOpcode() == Opcode.MOVE_OBJECT_FROM16;
                    if (i.getOpcode() == Opcode.INVOKE_STATIC_RANGE) {
                        MethodReference ref = (MethodReference) ((ReferenceInstruction) i).getReference();
                        nativeBridge |= "hvai1".equals(ref.getName())
                                && "[I".contentEquals(ref.getParameterTypes().get(1));
                    }
                }
            }
        }
        assertTrue(nativeBridge);
        assertTrue(objectMove);
    }

    @Test public void aputIsRoutedToNativeVm() throws Exception {
        Method m = method("write", "[I", "V", Arrays.asList(
                new ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                new ImmutableInstruction11n(Opcode.CONST_4, 1, 5),
                new ImmutableInstruction23x(Opcode.APUT, 1, 2, 0),
                new com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x(
                        Opcode.RETURN_VOID)));
        HighValueVmTransformer.Program p = HighValueVmTransformer.compile(13, signature(m), m);
        assertEquals(HighValueVmTransformer.OP_APUT_INT, p.ops.get(2).opcode);
        assertEquals(HighValueVmTransformer.Program.RETURN_VOID, p.returnType);
    }

    @Test public void autoSelectorChoosesNativeClassicOnly() throws Exception {
        Method m = method("length", "[I", "I", Arrays.asList(
                new ImmutableInstruction12x(Opcode.ARRAY_LENGTH, 1, 2),
                new ImmutableInstruction11x(Opcode.RETURN, 1)));
        AutomaticVmSelector.Selection result = AutomaticVmSelector.select(
                Collections.singletonList(dex(m)), true);
        assertEquals(1, result.getSelectedCount());
        assertEquals(1, result.getVmRules().size());
        assertTrue(result.getVm4Rules().isEmpty());
    }

    @Test(expected = java.io.IOException.class)
    public void methodCannotOverwriteArrayReferenceRegister() throws Exception {
        Method m = method("bad", "[I", "I", Arrays.asList(
                new ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                new ImmutableInstruction11x(Opcode.RETURN, 0)));
        HighValueVmTransformer.compile(14, signature(m), m);
    }

    @Test(expected = java.io.IOException.class)
    public void objectArrayRemainsUnsupported() throws Exception {
        Method m = method("objectArray", "[Ljava/lang/String;", "I", Arrays.asList(
                new ImmutableInstruction12x(Opcode.ARRAY_LENGTH, 1, 2),
                new ImmutableInstruction11x(Opcode.RETURN, 1)));
        HighValueVmTransformer.compile(15, signature(m), m);
    }
}
