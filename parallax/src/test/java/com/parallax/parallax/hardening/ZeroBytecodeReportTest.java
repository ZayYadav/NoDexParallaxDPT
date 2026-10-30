package com.parallax.parallax.hardening;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

public class ZeroBytecodeReportTest {

    @Test
    public void residualCodeIsCountedAndDeduplicated() {
        ProtectionReport report = ProtectionReport.getInstance();
        report.begin("in.apk", "00", "standard", Collections.emptyMap());
        Assert.assertEquals(0, report.residualCodeCount());

        report.recordResidualCode(Arrays.asList(
                "Lcom/example/A;->a()V",
                "Lcom/example/A;->a()V",
                "Lcom/example/B;->b(I)I"));
        Assert.assertEquals(2, report.residualCodeCount());

        report.recordResidualCode(Collections.singletonList(null));
        report.recordResidualCode(null);
        Assert.assertEquals(2, report.residualCodeCount());

        Assert.assertEquals(Arrays.asList("Lcom/example/A;->a()V", "Lcom/example/B;->b(I)I"),
                report.residualCodeSample(10));
    }

    @Test
    public void residualCodeSampleIsBounded() {
        ProtectionReport report = ProtectionReport.getInstance();
        report.begin("in.apk", "00", "standard", Collections.emptyMap());
        for (int i = 0; i < 50; i++) {
            report.recordResidualCode(Collections.singletonList("Lcom/example/C;->m" + i + "()V"));
        }
        Assert.assertEquals(50, report.residualCodeCount());
        Assert.assertEquals(5, report.residualCodeSample(5).size());
    }
}
