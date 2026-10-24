package com.parallax.parallax.hardening;

import com.parallax.parallax.util.LogUtils;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Machine-readable and human-readable protection report for a single build.
 *
 * The counters are filled by the pipeline (VM routing, DPT extraction, signing) and the
 * report is written next to the protected APK by {@link OneWaySeal.Session#finish(String)}.
 * Nothing in this class weakens runtime protection: it only records what actually ran, so
 * an operator can see deferred methods instead of trusting a green build blindly.
 */
public final class ProtectionReport {

    private static final ProtectionReport INSTANCE = new ProtectionReport();

    private static final String SCHEMA = "parallax-protection-report/v2";
    static final String JSON_SUFFIX = ".security.json";
    private static final String TEXT_SUFFIX = ".security.txt";

    private static final String[] LIMITATIONS = {
            "In-process defenses cannot stop a root reader using /proc/<pid>/mem or process_vm_readv.",
            "The payload seal authenticates bytes; it does not make a determined reverse engineer's work impossible.",
            "Keep truly critical logic (license checks, secret derivation) on a server you control.",
    };

    private final AtomicInteger dptTotal = new AtomicInteger();
    private final AtomicInteger dptProtected = new AtomicInteger();
    private final AtomicInteger dptExcluded = new AtomicInteger();
    private final AtomicInteger dptDeferred = new AtomicInteger();
    private final AtomicInteger dptDuplicateCode = new AtomicInteger();

    private final Map<String, String> inputDexHashes = new ConcurrentHashMap<>();
    private final Map<String, String> signing = new ConcurrentHashMap<>();
    private final List<AuditEntry> audit = Collections.synchronizedList(new ArrayList<>());
    private final Object writeLock = new Object();

    private volatile String inputPath;
    private volatile String inputSha256;
    private volatile String profile = "standard";
    private volatile VmCoverage vm = VmCoverage.EMPTY;

    private ProtectionReport() {
    }

    public static ProtectionReport getInstance() {
        return INSTANCE;
    }

    public static final class VmCoverage {
        public static final VmCoverage EMPTY = new VmCoverage(0, 0, 0, 0, 0);

        public final int total;
        public final int eligible;
        public final int routed;
        public final int deferred;
        public final int unsupported;

        public VmCoverage(int total, int eligible, int routed, int deferred, int unsupported) {
            this.total = total;
            this.eligible = eligible;
            this.routed = routed;
            this.deferred = deferred;
            this.unsupported = unsupported;
        }
    }

    private static final class AuditEntry {
        final String check;
        final boolean ok;
        final String detail;

        AuditEntry(String check, boolean ok, String detail) {
            this.check = check;
            this.ok = ok;
            this.detail = detail;
        }
    }

    public synchronized void begin(String inputPath,
                                   String inputSha256,
                                   String profile,
                                   Map<String, String> dexHashes) {
        this.inputPath = inputPath;
        this.inputSha256 = inputSha256;
        this.profile = profile == null ? "standard" : profile;
        dptTotal.set(0);
        dptProtected.set(0);
        dptExcluded.set(0);
        dptDeferred.set(0);
        dptDuplicateCode.set(0);
        vm = VmCoverage.EMPTY;
        inputDexHashes.clear();
        if (dexHashes != null) {
            inputDexHashes.putAll(dexHashes);
        }
        signing.clear();
        audit.clear();
    }

    public void addDptStats(int total, int protectedMethods, int excluded,
                            int deferred, int duplicateCode) {
        dptTotal.addAndGet(Math.max(0, total));
        dptProtected.addAndGet(Math.max(0, protectedMethods));
        dptExcluded.addAndGet(Math.max(0, excluded));
        dptDeferred.addAndGet(Math.max(0, deferred));
        dptDuplicateCode.addAndGet(Math.max(0, duplicateCode));
    }

    public void setVmCoverage(int total, int eligible, int routed, int deferred, int unsupported) {
        vm = new VmCoverage(total, eligible, routed, deferred, unsupported);
    }

    public void recordSigning(boolean signed, boolean certificatePinned,
                              String expectedSha256, String detail) {
        signing.put("signed", Boolean.toString(signed));
        signing.put("certificate_pinned", Boolean.toString(certificatePinned));
        signing.put("expected_sha256", expectedSha256 == null ? "" : expectedSha256);
        signing.put("detail", detail == null ? "" : detail);
    }

    public void addAudit(String check, boolean ok, String detail) {
        audit.add(new AuditEntry(check, ok, detail == null ? "" : detail));
    }

    private int protectedMethods() {
        return dptProtected.get();
    }

    private int deferredMethods() {
        return dptDeferred.get() + dptDuplicateCode.get();
    }

    private double dptCoveragePercent() {
        int protectable = Math.max(0, dptTotal.get() - dptExcluded.get());
        if (protectable == 0) {
            return 0.0;
        }
        return (protectedMethods() * 100.0) / protectable;
    }

    private double vmCoveragePercent() {
        VmCoverage snapshot = vm;
        if (snapshot.total == 0) {
            return 0.0;
        }
        return (snapshot.routed * 100.0) / snapshot.total;
    }

    /**
     * Writes {@code <output>.security.json} and {@code <output>.security.txt}.
     */
    public File[] writeReports(File output) throws IOException {
        synchronized (writeLock) {
            String outputSha256 = OneWaySeal.sha256(output);
            long size = output.length();
            List<AuditEntry> auditSnapshot;
            synchronized (audit) {
                auditSnapshot = new ArrayList<>(audit);
            }
            Map<String, String> signingSnapshot = new LinkedHashMap<>(signing);
            Map<String, String> dexSnapshot = new LinkedHashMap<>(inputDexHashes);

            JSONObject root = new JSONObject();
            root.put("schema", SCHEMA);
            root.put("generated_at", Instant.now().toString());
            root.put("profile", profile);

            JSONObject input = new JSONObject();
            input.put("path", inputPath == null ? "" : inputPath);
            input.put("sha256", inputSha256 == null ? "" : inputSha256);
            JSONObject inputDex = new JSONObject();
            for (Map.Entry<String, String> entry : dexSnapshot.entrySet()) {
                inputDex.put(entry.getKey(), entry.getValue());
            }
            input.put("dex_sha256", inputDex);
            root.put("input", input);

            JSONObject outputJson = new JSONObject();
            outputJson.put("path", output.getAbsolutePath());
            outputJson.put("sha256", outputSha256);
            outputJson.put("size_bytes", size);
            root.put("output", outputJson);

            JSONObject signingJson = new JSONObject();
            signingJson.put("signed", Boolean.parseBoolean(signingSnapshot.get("signed")));
            signingJson.put("certificate_pinned",
                    Boolean.parseBoolean(signingSnapshot.get("certificate_pinned")));
            String expected = signingSnapshot.get("expected_sha256");
            signingJson.put("expected_sha256", expected == null || expected.isEmpty()
                    ? JSONObject.NULL : expected);
            signingJson.put("detail", signingSnapshot.getOrDefault("detail", ""));
            root.put("signing", signingJson);

            JSONObject methods = new JSONObject();
            methods.put("total", dptTotal.get());
            methods.put("excluded", dptExcluded.get());
            methods.put("dpt_protected", protectedMethods());
            methods.put("dpt_deferred", deferredMethods());
            methods.put("dpt_duplicate_code", dptDuplicateCode.get());
            methods.put("vm_routed", vm.routed);
            methods.put("vm_eligible", vm.eligible);
            methods.put("vm_deferred", vm.deferred);
            methods.put("vm_unsupported", vm.unsupported);
            methods.put("dpt_coverage_percent", round(dptCoveragePercent()));
            methods.put("vm_coverage_percent", round(vmCoveragePercent()));
            root.put("method_coverage", methods);

            JSONArray auditJson = new JSONArray();
            for (AuditEntry entry : auditSnapshot) {
                JSONObject item = new JSONObject();
                item.put("check", entry.check);
                item.put("ok", entry.ok);
                item.put("detail", entry.detail);
                auditJson.put(item);
            }
            root.put("audit", auditJson);

            JSONArray limitations = new JSONArray();
            for (String limitation : LIMITATIONS) {
                limitations.put(limitation);
            }
            root.put("limitations", limitations);

            File jsonFile = new File(output.getAbsolutePath() + JSON_SUFFIX);
            Files.write(jsonFile.toPath(), root.toString(2).getBytes(StandardCharsets.UTF_8));

            StringBuilder text = new StringBuilder();
            text.append("PARALLAX PROTECTION REPORT v2\n");
            text.append("generated=").append(Instant.now()).append('\n');
            text.append("profile=").append(profile).append('\n');
            text.append("input=").append(inputPath == null ? "" : inputPath).append('\n');
            text.append("input_sha256=").append(inputSha256 == null ? "" : inputSha256).append('\n');
            text.append("output=").append(output.getAbsolutePath()).append('\n');
            text.append("output_sha256=").append(outputSha256).append('\n');
            text.append("output_size_bytes=").append(size).append('\n');
            text.append("signing_signed=").append(signingSnapshot.getOrDefault("signed", "false")).append('\n');
            text.append("signing_certificate_pinned=")
                    .append(signingSnapshot.getOrDefault("certificate_pinned", "false")).append('\n');
            text.append("signing_expected_sha256=")
                    .append(signingSnapshot.getOrDefault("expected_sha256", "")).append('\n');
            text.append("signing_detail=").append(signingSnapshot.getOrDefault("detail", "")).append('\n');
            text.append("methods_total=").append(dptTotal.get()).append('\n');
            text.append("methods_excluded=").append(dptExcluded.get()).append('\n');
            text.append("methods_dpt_protected=").append(protectedMethods()).append('\n');
            text.append("methods_dpt_deferred=").append(deferredMethods()).append('\n');
            text.append("methods_vm_routed=").append(vm.routed).append('\n');
            text.append("methods_vm_eligible=").append(vm.eligible).append('\n');
            text.append("methods_vm_deferred=").append(vm.deferred).append('\n');
            text.append("methods_vm_unsupported=").append(vm.unsupported).append('\n');
            text.append("dpt_coverage_percent=").append(round(dptCoveragePercent())).append('\n');
            text.append("vm_coverage_percent=").append(round(vmCoveragePercent())).append('\n');
            for (AuditEntry entry : auditSnapshot) {
                text.append("audit=").append(entry.check).append(':')
                        .append(entry.ok ? "ok" : "FAILED").append(':')
                        .append(entry.detail).append('\n');
            }
            text.append("limitations:\n");
            for (String limitation : LIMITATIONS) {
                text.append("- ").append(limitation).append('\n');
            }

            File textFile = new File(output.getAbsolutePath() + TEXT_SUFFIX);
            Files.write(textFile.toPath(), text.toString().getBytes(StandardCharsets.UTF_8));

            LogUtils.info("Protection report written: %s", jsonFile.getAbsolutePath());
            LogUtils.info("Protection report written: %s", textFile.getAbsolutePath());
            return new File[]{jsonFile, textFile};
        }
    }

    private static double round(double value) {
        return Double.parseDouble(String.format(Locale.US, "%.1f", value));
    }
}
