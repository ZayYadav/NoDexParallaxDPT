package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class VmBytecodeAuditTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private File makeOriginalDex() throws Exception {
        ImmutableMethod selected = new ImmutableMethod(
                "Lsample/Audit;", "mix", Collections.emptyList(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, new ImmutableMethodImplementation(1, Arrays.asList(
                        new ImmutableInstruction11n(Opcode.CONST_4, 0, 7),
                        new ImmutableInstruction11x(Opcode.RETURN, 0)), null, null));
        ImmutableMethod untouched = new ImmutableMethod(
                "Lsample/Audit;", "keep", Collections.emptyList(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, new ImmutableMethodImplementation(1, Arrays.asList(
                        new ImmutableInstruction10x(Opcode.NOP),
                        new ImmutableInstruction10x(Opcode.NOP),
                        new ImmutableInstruction10x(Opcode.NOP),
                        new ImmutableInstruction10x(Opcode.NOP),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null));
        ImmutableClassDef def = new ImmutableClassDef("Lsample/Audit;",
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, Collections.emptyList(),
                Arrays.asList(selected, untouched));
        File file = folder.newFile("classes.dex");
        DexFileFactory.writeDexFile(file.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), Collections.singletonList(def)));
        return file;
    }

    @Test public void verifiesOnlyConvertedTrampolinesAndOriginalBytePercent() throws Exception {
        File source = makeOriginalDex();
        VmBytecodeAudit audit = VmBytecodeAudit.capture(Collections.singletonList(source));
        File rewritten = folder.newFile("rewritten.dex");
        HighValueVmTransformer.Result transformed = HighValueVmTransformer.transform(
                source, rewritten,
                Collections.singletonList(new HighValueVmTransformer.Rule(
                        "Lsample/Audit;->mix()I")), 5, "LParallax/Enc/CrackWarTeamMC;");
        VmBytecodeAudit.Result verified = audit.verifyRewritten(
                Collections.singletonList(rewritten), transformed.getPrograms(), 0);
        assertEquals(1, verified.convertedMethods);
        assertTrue(verified.originalBytes > verified.convertedBytes);
        assertTrue(verified.percent() > 0.0 && verified.percent() < 75.0);
        try {
            audit.verifyRewritten(Collections.singletonList(rewritten),
                    transformed.getPrograms(), 75);
            fail("Threshold should reject incomplete bytecode conversion");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("below required"));
        }
    }

    @Test public void refusesToCountOriginalDexAsConverted() throws Exception {
        File original = makeOriginalDex();
        VmBytecodeAudit audit = VmBytecodeAudit.capture(Collections.singletonList(original));
        File rewritten = folder.newFile("rewritten.dex");
        HighValueVmTransformer.Result transformed = HighValueVmTransformer.transform(
                original, rewritten,
                Collections.singletonList(new HighValueVmTransformer.Rule(
                        "Lsample/Audit;->mix()I")), 7, "LParallax/Enc/CrackWarTeamMC;");
        try {
            audit.verifyRewritten(Collections.singletonList(original),
                    transformed.getPrograms(), 0);
            fail("Original body must never be accepted as a VM trampoline");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("not proven removed"));
        }
    }
}
