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
import com.android.tools.smali.dexlib2.immutable.*;
import com.android.tools.smali.dexlib2.immutable.instruction.*;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.File;
import java.util.*;
import static org.junit.Assert.*;

public class NarrowPrimitiveVmTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private Method sample(String name, List<String> types, String returns, boolean instance) {
        List<ImmutableMethodParameter> params = new ArrayList<>();
        for (String type : types) params.add(new ImmutableMethodParameter(type, null, null));
        int flags = AccessFlags.PUBLIC.getValue()
                | (instance ? 0 : AccessFlags.STATIC.getValue());
        return new ImmutableMethod("Lsample/NarrowMath;", name, params, returns,
                flags, null, null, new ImmutableMethodImplementation(
                types.size() + (instance ? 2 : 1), Arrays.asList(
                    new ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                    new ImmutableInstruction11x(Opcode.RETURN, 0)),
                null, null));
    }

    private Method rewrite(Method original) throws Exception {
        ImmutableClassDef klass = new ImmutableClassDef("Lsample/NarrowMath;",
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, Collections.emptyList(),
                Collections.singletonList(original));
        File source = folder.newFile(original.getName() + "-source.dex");
        File rewritten = folder.newFile(original.getName() + "-rewritten.dex");
        DexFileFactory.writeDexFile(source.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), Collections.singletonList(klass)));
        StringBuilder sig = new StringBuilder(original.getDefiningClass())
                .append("->").append(original.getName()).append('(');
        for (CharSequence arg : original.getParameterTypes()) sig.append(arg);
        sig.append(')').append(original.getReturnType());
        HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                source, rewritten, Collections.singletonList(
                        new HighValueVmTransformer.Rule(sig.toString())),
                11, "LParallax/Enc/CrackWarTeamMC;");
        assertEquals(1, result.getPrograms().size());
        assertEquals(HighValueVmTransformer.Program.RETURN_INT,
                result.getPrograms().get(0).returnType);
        for (ClassDef def : DexFileFactory.loadDexFile(rewritten, Opcodes.getDefault()).getClasses())
            for (Method method : def.getMethods()) return method;
        throw new AssertionError("No transformed method");
    }

    @Test public void booleanMethodKeepsOriginalDescriptorAndUsesJintBridge() throws Exception {
        Method method = rewrite(sample("booleanCase", Arrays.asList("Z","B","S","C"), "Z", false));
        boolean masked = false, bridge = false;
        for (Instruction insn : method.getImplementation().getInstructions()) {
            masked |= insn.getOpcode() == Opcode.AND_INT_LIT8;
            if (insn.getOpcode() == Opcode.INVOKE_STATIC_RANGE) {
                MethodReference target = (MethodReference) ((ReferenceInstruction) insn).getReference();
                bridge |= "hvi4".equals(target.getName())
                        && "I".equals(target.getReturnType())
                        && target.getParameterTypes().size() == 5;
            }
        }
        assertEquals("Z", method.getReturnType());
        assertTrue(masked);
        assertTrue(bridge);
    }

    @Test public void instanceByteShortCharReturnsAreNarrowed() throws Exception {
        String[] types = {"B", "S", "C"};
        Opcode[] expected = {Opcode.INT_TO_BYTE, Opcode.INT_TO_SHORT, Opcode.INT_TO_CHAR};
        for (int i=0; i<types.length; i++) {
            Method result = rewrite(sample("narrow"+i,
                    Collections.singletonList(types[i]), types[i], true));
            boolean found = false;
            for (Instruction insn : result.getImplementation().getInstructions())
                found |= insn.getOpcode() == expected[i];
            assertTrue(types[i] + " cast missing", found);
        }
    }

    @Test(expected = java.io.IOException.class)
    public void referenceMethodStillRejected() throws Exception {
        Method method = sample("obj", Collections.singletonList("Ljava/lang/Object;"), "I", false);
        HighValueVmTransformer.compile(1, "Lsample/NarrowMath;->obj(Ljava/lang/Object;)I", method);
    }
}
