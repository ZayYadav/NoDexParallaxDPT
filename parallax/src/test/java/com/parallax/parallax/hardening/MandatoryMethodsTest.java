package com.parallax.parallax.hardening;

import com.parallax.parallax.dex.HighValueVmTransformer;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;

public class MandatoryMethodsTest {

    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void dptCoverageSatisfiesGate() throws Exception {
        load(Arrays.asList("# critical", "Lcom/example/Security;->mix(III)I"));
        MandatoryMethods.beginBuild();
        MandatoryMethods.recordDpt("Lcom/example/Security;->mix(III)I");

        MandatoryMethods.verify();
    }

    @Test
    public void vmRuleCoverageSatisfiesGate() throws Exception {
        load(Arrays.asList("Lcom/example/Security;->secret(ILjava/lang/String;)V"));
        MandatoryMethods.beginBuild();

        File rules = temporaryFolder.newFile("rules.txt");
        Files.write(rules.toPath(),
                "Lcom/example/Security;->secret(*)V\n".getBytes(StandardCharsets.UTF_8));
        List<HighValueVmTransformer.Rule> parsed = HighValueVmTransformer.loadRules(
                rules.getAbsolutePath());
        MandatoryMethods.recordVm(parsed);

        MandatoryMethods.verify();
    }

    @Test
    public void missingMandatoryMethodFailsBuild() throws Exception {
        load(Arrays.asList("Lcom/example/Security;->mix(III)I"));
        MandatoryMethods.beginBuild();
        MandatoryMethods.recordDpt("Lcom/example/Security;->other()V");

        try {
            MandatoryMethods.verify();
            Assert.fail("unprotected mandatory method must fail the build");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("Lcom/example/Security;->mix(III)I"));
        }
    }

    @Test
    public void emptyFileIsRejected() throws Exception {
        File file = temporaryFolder.newFile("empty.txt");
        Files.write(file.toPath(), new byte[0]);

        try {
            MandatoryMethods.load(file);
            Assert.fail("empty mandatory list must be rejected");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("empty"));
        }
    }

    private void load(List<String> lines) throws Exception {
        File file = temporaryFolder.newFile("mandatory-" + System.nanoTime() + ".txt");
        Files.write(file.toPath(), lines);
        MandatoryMethods.load(file);
    }
}
