package com.parallax.parallax.dex;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import org.junit.Test;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class RefVmCompilerTest {
    private static final String CLASS = "Lcom/example/RefSample;";

    private static List<MethodParameter> params(String... types) {
        List<MethodParameter> parameters = new ArrayList<>(types.length);
        for (String type : types) {
            parameters.add(new ImmutableMethodParameter(type, null, null));
        }
        return parameters;
    }

    private static Method addMethod() {
        List<Instruction> code = new ArrayList<>();
        code.add(new ImmutableInstruction23x(Opcode.ADD_INT, 0, 1, 2));
        code.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        return new ImmutableMethod(CLASS, "add", params("I", "I"), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, new ImmutableMethodImplementation(3, code, null, null));
    }

    private static Method constructor() {
        ImmutableMethodReference objectInit = new ImmutableMethodReference(
                "Ljava/lang/Object;", "<init>", Collections.emptyList(), "V");
        List<Instruction> code = new ArrayList<>();
        code.add(new ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objectInit));
        code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(CLASS, "<init>", Collections.emptyList(), "V",
                AccessFlags.PUBLIC.getValue(), null, null,
                new ImmutableMethodImplementation(1, code, null, null));
    }

    private static File writeSampleDex(File dir) throws Exception {
        ClassDef classDef = new ImmutableClassDef(CLASS, AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;", null, null, null, null,
                List.of(addMethod(), constructor()));
        File dex = new File(dir, "classes.dex");
        DexFileFactory.writeDexFile(dex.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(classDef)));
        return dex;
    }

    @Test
    public void numericStaticMethodIsEligibleAndConstructorIsNot() {
        assertTrue(RefVmCompiler.eligible(addMethod()));
        assertFalse(RefVmCompiler.eligible(constructor()));
    }

    @Test
    public void compileTranslatesArithmeticProgram() throws Exception {
        RefVmProgram program = RefVmCompiler.compile(0x20000007, addMethod());
        assertEquals(0x20000007, program.id);
        assertEquals(RefVmProgram.RET_INT, program.returnType);
        assertFalse(program.instance);
        assertEquals(2, program.paramKinds.length);
        assertEquals(2, program.parameterRegisters);
        assertEquals(CLASS + "->add(II)I", program.getSignature());
        assertTrue(program.ops.size() >= 2);
    }

    @Test
    public void transformReplacesBodyWithBridgeTrampoline() throws Exception {
        File dir = java.nio.file.Files.createTempDirectory("refvm").toFile();
        File dex = writeSampleDex(dir);
        File rewritten = new File(dir, "out.dex");

        List<Method> selected = List.of(addMethod());
        RefVmCompiler.Result result = RefVmCompiler.transform(
                dex, rewritten, selected, RefVmCompiler.REF_VM_ID_BASE,
                "LParallax/Enc/CrackWarTeamMC;");

        assertEquals(1, result.getPrograms().size());
        assertEquals(RefVmCompiler.REF_VM_ID_BASE + 1, result.getNextId());

        DexBackedDexFile reloaded = DexFileFactory.loadDexFile(rewritten, Opcodes.getDefault());
        Method add = null;
        for (ClassDef classDef : reloaded.getClasses()) {
            for (Method method : classDef.getMethods()) {
                if ("add".equals(method.getName())) add = method;
            }
        }
        assertNotNull(add);
        boolean invokesBridge = false;
        boolean keepsAdd = false;
        for (Instruction instruction : add.getImplementation().getInstructions()) {
            if (instruction.getOpcode() == Opcode.ADD_INT) keepsAdd = true;
            if (instruction.getOpcode() == Opcode.INVOKE_STATIC) {
                MethodReference reference = (MethodReference)
                        ((ReferenceInstruction) instruction).getReference();
                if ("hvu".equals(reference.getName())
                        && "LParallax/Enc/CrackWarTeamMC;".equals(reference.getDefiningClass())) {
                    invokesBridge = true;
                }
            }
        }
        assertTrue("trampoline must call the native bridge", invokesBridge);
        assertFalse("original arithmetic must be gone", keepsAdd);
    }

    @Test
    public void selectSkipsAlreadyVirtualizedSignatures() throws Exception {
        File dir = java.nio.file.Files.createTempDirectory("refvm-select").toFile();
        File dex = writeSampleDex(dir);
        DexBackedDexFile parsed = DexFileFactory.loadDexFile(dex, Opcodes.getDefault());

        List<Method> all = RefVmCompiler.select(parsed, RefVmCompiler.MAX_PROGRAMS);
        assertEquals(1, all.size());
        assertEquals("add", all.get(0).getName());

        List<Method> none = RefVmCompiler.select(parsed, RefVmCompiler.MAX_PROGRAMS,
                List.of(CLASS + "->add(II)I"));
        assertTrue(none.isEmpty());
    }
}
