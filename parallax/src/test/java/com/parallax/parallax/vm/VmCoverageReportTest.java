package com.parallax.parallax.vm;

import org.json.JSONObject;
import org.junit.Assert;
import org.junit.Test;

/** Coverage numbers must never promote unsupported methods into protected ones. */
public class VmCoverageReportTest {

    @Test
    public void unsupportedMethodsAreExcludedFromCoverageNumerator() {
        VmCoverageReport report = new VmCoverageReport();
        report.setTotalMethods(10);
        report.setEligibleMethods(4);
        report.addUnsupported("Lcom/app/A;->f()I", "unsupported opcode INVOKE_VIRTUAL");
        report.addUnsupported("Lcom/app/B;->g()I", "try/catch present");
        report.markTransformed("Lcom/app/A;->h()I", false);
        report.markTransformed("Lcom/app/C;->i()I", true);

        Assert.assertEquals(2, report.getUnsupportedTotal());
        Assert.assertEquals(2, report.getTransformedTotal());
        Assert.assertEquals(1, report.getTransformedVm());
        Assert.assertEquals(1, report.getTransformedVm4());
        Assert.assertEquals(0.5, report.eligibleCoverage(), 0.0001);
    }

    @Test
    public void perClassAndPackageBreakdownAreReported() {
        VmCoverageReport report = new VmCoverageReport();
        report.recordMethod("Lcom/example/alpha/Helper;->a()I", true);
        report.markTransformed("Lcom/example/alpha/Helper;->a()I", true);
        report.recordMethod("Lcom/example/beta/Other;->b()I", false);
        report.addUnsupported("Lcom/example/beta/Other;->b()I", "non-int parameter");

        JSONObject json = report.toJson();
        JSONObject classes = json.getJSONObject("per_class");
        JSONObject packages = json.getJSONObject("per_package");
        Assert.assertEquals(1, classes.getJSONObject("Helper").getInt("transformed"));
        Assert.assertEquals(1, packages.getJSONObject("com.example.alpha").getInt("transformed"));
        Assert.assertEquals(0, packages.getJSONObject("com.example.beta").getInt("transformed"));
        Assert.assertEquals(2, json.getInt("total_methods"));
    }

    @Test
    public void zeroEligibleMethodsProducesZeroCoverage() {
        VmCoverageReport report = new VmCoverageReport();
        Assert.assertEquals(0.0, report.eligibleCoverage(), 0.0);
    }
}
