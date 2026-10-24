package com.parallax.parallax.dex;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class AutoCriticalAnalyzerTest {

    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void detectsCryptoInObfuscatedMethodAndKeepsOrdinaryMethodLow() throws Exception {
        File dex = temporaryFolder.newFile("classes.dex");
        DexFileFactory.writeDexFile(dex.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(
                        obfuscatedActivity(),
                        ordinaryClass()
                )));

        AutoCriticalAnalyzer.Analysis analysis =
                AutoCriticalAnalyzer.analyze(Collections.singletonList(dex));

        AutoCriticalAnalyzer.Candidate crypto = analysis.get(
                "Lcom/example/Obfuscated;->a()Ljava/security/MessageDigest;");
        assertNotNull(crypto);
        assertEquals(AutoCriticalAnalyzer.Confidence.HIGH, crypto.getConfidence());
        assertTrue(crypto.isCryptoApi());
        assertTrue(crypto.isObfuscatedName());
        assertTrue(crypto.getReasons().contains("crypto-api"));

        AutoCriticalAnalyzer.Candidate ordinary = analysis.get(
                "Lcom/example/Ordinary;->calc(II)I");
        assertNotNull(ordinary);
        assertEquals(AutoCriticalAnalyzer.Confidence.LOW, ordinary.getConfidence());
        assertEquals(3, analysis.getTotalMethods());
        assertEquals(0, analysis.getExcludedMethods());
    }

    @Test
    public void recognizesEntryPointAndCallGraphWithoutUsingMethodNamesForConfidence() throws Exception {
        File dex = temporaryFolder.newFile("entry.dex");
        DexFileFactory.writeDexFile(dex.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(obfuscatedActivity())));

        AutoCriticalAnalyzer.Analysis analysis =
                AutoCriticalAnalyzer.analyze(Collections.singletonList(dex));

        AutoCriticalAnalyzer.Candidate lifecycle = analysis.get(
                "Lcom/example/Obfuscated;->onCreate(Landroid/os/Bundle;)V");
        assertNotNull(lifecycle);
        assertTrue(lifecycle.isEntryPoint());
        assertEquals(AutoCriticalAnalyzer.Confidence.MEDIUM, lifecycle.getConfidence());

        AutoCriticalAnalyzer.Candidate callee = analysis.get(
                "Lcom/example/Obfuscated;->a()Ljava/security/MessageDigest;");
        assertNotNull(callee);
        assertTrue(callee.isReachableFromEntry());
        assertEquals(AutoCriticalAnalyzer.Confidence.HIGH, callee.getConfidence());
    }

    @Test
    public void handlesMultipleDexFiles() throws Exception {
        File first = temporaryFolder.newFile("classes.dex");
        File second = temporaryFolder.newFile("classes2.dex");
        DexFileFactory.writeDexFile(first.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(ordinaryClass())));
        DexFileFactory.writeDexFile(second.getAbsolutePath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(obfuscatedActivity())));

        AutoCriticalAnalyzer.Analysis analysis =
                AutoCriticalAnalyzer.analyze(List.of(first, second));

        assertEquals(3, analysis.getTotalMethods());
        assertNotNull(analysis.get("Lcom/example/Obfuscated;->a()Ljava/security/MessageDigest;"));
    }

    private static ImmutableClassDef obfuscatedActivity() {
        ImmutableMethod crypto = method("Lcom/example/Obfuscated;", "a",
                Collections.emptyList(), "Ljava/security/MessageDigest;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction21c(Opcode.CONST_STRING, 0,
                                new ImmutableStringReference("SHA-256")),
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1,
                                0, 0, 0, 0, 0,
                                new ImmutableMethodReference(
                                        "Ljava/security/MessageDigest;", "getInstance",
                                        Collections.singletonList("Ljava/lang/String;"),
                                        "Ljava/security/MessageDigest;")),
                        new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                        new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                ), null, null));

        ImmutableMethod onCreate = method("Lcom/example/Obfuscated;", "onCreate",
                Collections.singletonList("Landroid/os/Bundle;"), "V",
                AccessFlags.PUBLIC.getValue(),
                new ImmutableMethodImplementation(1, List.of(
                        new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0,
                                0, 0, 0, 0, 0,
                                new ImmutableMethodReference("Lcom/example/Obfuscated;", "a",
                                        Collections.emptyList(),
                                        "Ljava/security/MessageDigest;")),
                        new ImmutableInstruction10x(Opcode.RETURN_VOID)
                ), null, null));

        return new ImmutableClassDef("Lcom/example/Obfuscated;",
                AccessFlags.PUBLIC.getValue(), "Landroid/app/Activity;",
                Collections.emptyList(), null, null, null,
                List.of(crypto, onCreate));
    }

    private static ImmutableClassDef ordinaryClass() {
        ImmutableMethod calc = method("Lcom/example/Ordinary;", "calc",
                List.of("I", "I"), "I", AccessFlags.PUBLIC.getValue()
                        | AccessFlags.STATIC.getValue(),
                new ImmutableMethodImplementation(3, List.of(
                        new ImmutableInstruction23x(Opcode.ADD_INT, 0, 1, 2),
                        new ImmutableInstruction11x(Opcode.RETURN, 0)
                ), null, null));
        return new ImmutableClassDef("Lcom/example/Ordinary;",
                AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                Collections.emptyList(), null, null, null,
                Collections.singletonList(calc));
    }

    private static ImmutableMethod method(String owner, String name,
                                          List<String> parameters, String returnType,
                                          int accessFlags, ImmutableMethodImplementation implementation) {
        List<ImmutableMethodParameter> params = new ArrayList<>();
        for (String parameter : parameters) {
            params.add(new ImmutableMethodParameter(parameter, null, null));
        }
        return new ImmutableMethod(owner, name, params, returnType, accessFlags,
                null, null, implementation);
    }
}
