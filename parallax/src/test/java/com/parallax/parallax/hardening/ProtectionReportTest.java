package com.parallax.parallax.hardening;

import org.json.JSONObject;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;

public class ProtectionReportTest {

    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void writesJsonAndTextReports() throws Exception {
        File input = temporaryFolder.newFile("input.apk");
        Files.write(input.toPath(), "input".getBytes(StandardCharsets.UTF_8));
        File output = temporaryFolder.newFile("protected.apk");
        Files.write(output.toPath(), "protected".getBytes(StandardCharsets.UTF_8));

        ProtectionReport report = ProtectionReport.getInstance();
        report.begin(input.getAbsolutePath(), "input-sha", "one-way-v2",
                Collections.singletonMap("classes.dex", "dex-sha"));
        report.addDptStats(100, 70, 10, 15, 5);
        report.setVmCoverage(100, 80, 20, 60, 20);
        report.recordSigning(true, false, null, "signed during protection");
        report.addAudit("unit-test", true, "ok");

        File[] files = report.writeReports(output);

        Assert.assertEquals(2, files.length);
        Assert.assertTrue(files[0].isFile());
        Assert.assertTrue(files[1].isFile());

        String json = new String(Files.readAllBytes(files[0].toPath()), StandardCharsets.UTF_8);
        JSONObject root = new JSONObject(json);
        Assert.assertEquals("parallax-protection-report/v2", root.getString("schema"));
        Assert.assertEquals("one-way-v2", root.getString("profile"));
        Assert.assertEquals("dex-sha",
                root.getJSONObject("input").getJSONObject("dex_sha256").getString("classes.dex"));
        Assert.assertFalse(root.getJSONObject("signing").getBoolean("certificate_pinned"));
        Assert.assertEquals(100, root.getJSONObject("method_coverage").getInt("total"));
        Assert.assertEquals(70, root.getJSONObject("method_coverage").getInt("dpt_protected"));
        Assert.assertEquals(77.8, root.getJSONObject("method_coverage")
                .getDouble("dpt_coverage_percent"), 0.01);
        Assert.assertEquals(20, root.getJSONObject("method_coverage").getInt("vm_routed"));
        Assert.assertTrue(root.getJSONArray("audit").length() >= 1);
    }

    @Test
    public void reportCanBeGeneratedWithoutSigningOrVm() throws Exception {
        File input = temporaryFolder.newFile("unsigned-input.apk");
        Files.write(input.toPath(), "input".getBytes(StandardCharsets.UTF_8));
        File output = temporaryFolder.newFile("unsigned-output.apk");
        Files.write(output.toPath(), "output".getBytes(StandardCharsets.UTF_8));

        ProtectionReport report = ProtectionReport.getInstance();
        report.begin(input.getAbsolutePath(), "sha", "standard", Collections.emptyMap());
        report.addDptStats(10, 0, 0, 10, 0);
        report.recordSigning(false, false, null, "left unsigned");

        File[] files = report.writeReports(output);
        JSONObject root = new JSONObject(
                new String(Files.readAllBytes(files[0].toPath()), StandardCharsets.UTF_8));

        Assert.assertFalse(root.getJSONObject("signing").getBoolean("signed"));
        Assert.assertFalse(root.getJSONObject("auto_critical").getBoolean("enabled"));
        Assert.assertEquals(0.0, root.getJSONObject("method_coverage")
                .getDouble("dpt_coverage_percent"), 0.01);
    }
}
