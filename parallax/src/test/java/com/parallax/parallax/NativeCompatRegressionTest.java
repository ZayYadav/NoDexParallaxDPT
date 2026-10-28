package com.parallax.parallax;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import static org.junit.Assert.*;

public class NativeCompatRegressionTest {
    private static String read(String file) throws Exception {
        Path root = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        while (root != null && !Files.isRegularFile(root.resolve("settings.gradle"))) {
            root = root.getParent();
        }
        assertNotNull("repository root", root);
        return Files.readString(root.resolve(file), StandardCharsets.UTF_8);
    }
    @Test public void nativeBootstrapDoesNotRequireExtractedSo() throws Exception {
        String bootstrap = read("shell/src/main/cpp/parallax_bootstrap.cpp");
        String script = read("shell/src/main/cpp/parallax_sections.ld");
        assertTrue(bootstrap.contains("__parallax_bitcode_start"));
        assertTrue(bootstrap.contains("__parallax_bitcode_end"));
        assertFalse(bootstrap.contains("get_elf_section("));
        assertTrue(script.contains("PROVIDE_HIDDEN(__parallax_bitcode_start"));
        assertTrue(script.contains("PROVIDE_HIDDEN(__parallax_bitcode_end"));
    }
    @Test public void foreignDexBuffersAreNeverCorrupted() throws Exception {
        String util = read("shell/src/main/cpp/parallax_util.cpp");
        String watchdog = read("shell/src/main/cpp/parallax_hardening.cpp");
        assertTrue(util.contains("scanForProtectedDexCopies()"));
        assertFalse(util.contains("scanAndSabotageForeignDexBuffers"));
        assertFalse(watchdog.contains("ForeignDexScanResult::repaired"));
    }
    @Test public void largeMultidexJniLoopsReleaseLocalReferences() throws Exception {
        String nativeSource = read("shell/src/main/cpp/parallax.cpp");
        assertTrue(nativeSource.contains("env->DeleteLocalRef(bb)"));
        assertTrue(nativeSource.contains("env->DeleteLocalRef(elementObj)"));
        assertTrue(nativeSource.contains("env->DeleteLocalRef(oneElements)"));
        assertTrue(nativeSource.contains("if (newDexElements == nullptr || clearPendingException(env))"));
    }
    @Test public void restorationWipesTemporaryPlaintextAndNeverGuessesBySize() throws Exception {
        String hooks = read("shell/src/main/cpp/parallax_hook.cpp");
        assertTrue(hooks.contains("secure_zero(tmp.data(), tmp.size())"));
        assertFalse(hooks.contains("Size-only fallback is allowed"));
        assertTrue(hooks.contains("kStableOffset"));
    }
}