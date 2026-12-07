package com.parallax.parallax;

import org.junit.Assert;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** CI configuration invariants: pinned actions, secret scan, SBOM, coverage manifest. */
public class SupplyChainSourceTest {

    private static Path root() {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        while (current != null && !Files.isRegularFile(current.resolve("settings.gradle"))) {
            current = current.getParent();
        }
        if (current == null) throw new AssertionError("cannot locate repository root");
        return current;
    }

    private static String read(String path) throws IOException {
        return new String(Files.readAllBytes(root().resolve(path)), StandardCharsets.UTF_8);
    }

    @Test
    public void allWorkflowActionsArePinnedToFullCommitShas() throws IOException {
        String build = read(".github/workflows/build.yml");
        String protect = read(".github/workflows/protect-p-apk.yml");
        for (String workflow : new String[] {build, protect}) {
            for (String line : workflow.split("\\R")) {
                if (!line.contains("uses:")) continue;
                String ref = line.substring(line.indexOf("uses:") + 5).trim();
                if (ref.startsWith("docker://") || ref.startsWith("./")) continue;
                String action = ref.split("@", 2)[0];
                Assert.assertTrue("unpinned action: " + line,
                        ref.matches(java.util.regex.Pattern.quote(action) + "@[0-9a-f]{40}( #.*)?"));
            }
        }
    }

    @Test
    public void releaseGateIncludesSecretScanSbomAndNativeChecks() throws IOException {
        String build = read(".github/workflows/build.yml");
        Assert.assertTrue(build.contains("gitleaks/gitleaks-action@"));
        Assert.assertTrue(build.contains("github/codeql-action/init@"));
        Assert.assertTrue(build.contains("generateSbom"));
        Assert.assertTrue(build.contains("sha256sum"));
        Assert.assertTrue(build.contains("GNU_RELRO"));
        Assert.assertTrue(build.contains("VM coverage") || build.contains("vm-coverage.json"));
    }
}
