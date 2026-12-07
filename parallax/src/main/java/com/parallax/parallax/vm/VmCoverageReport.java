package com.parallax.parallax.vm;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Honest virtualization coverage accounting.
 *
 * <p>Only methods whose Dalvik body was actually replaced by a native VM bridge and whose
 * VM program was sealed count as transformed. Unsupported, excluded and failed methods are
 * reported separately; they are never included in the coverage numerator.</p>
 */
public final class VmCoverageReport {

    private int totalMethods;
    private int eligibleMethods;
    private int selectedVm;
    private int selectedVm4;
    private int transformedVm;
    private int transformedVm4;
    private int excludedFramework;
    private int excludedByRules;
    private int transformationFailures;
    private int compatibilityFallbacks;
    private final Map<String, Integer> unsupportedReasons = new LinkedHashMap<>();
    private final List<String> unsupportedMethods = new ArrayList<>();
    private final List<String> fallbackDetails = new ArrayList<>();
    private final Map<String, Entry> perClass = new LinkedHashMap<>();
    private final Map<String, Entry> perPackage = new LinkedHashMap<>();
    private final Set<String> equivalencePassed = new LinkedHashSet<>();
    private final Set<String> equivalenceFailed = new LinkedHashSet<>();

    private static final class Entry {
        int total;
        int eligible;
        int transformed;
    }

    public void setTotalMethods(int value) { totalMethods = value; }
    public void setEligibleMethods(int value) { eligibleMethods = value; }
    public void setSelectedVm(int value) { selectedVm = value; }
    public void setSelectedVm4(int value) { selectedVm4 = value; }
    public void setExcludedFramework(int value) { excludedFramework = value; }
    public void setExcludedByRules(int value) { excludedByRules = value; }
    public void setTransformationFailures(int value) { transformationFailures = value; }

    public void addUnsupported(String signature, String reason) {
        unsupportedReasons.merge(reason, 1, Integer::sum);
        if (unsupportedMethods.size() < 4096) {
            unsupportedMethods.add(signature + " :: " + reason);
        }
    }

    public void addFallback(String detail) {
        compatibilityFallbacks++;
        fallbackDetails.add(detail);
    }

    public void markTransformed(String signature, boolean vm4) {
        if (vm4) transformedVm4++; else transformedVm++;
        bump(perClass, ownerOf(signature), true, true);
        bump(perPackage, packageOf(signature), true, true);
    }

    public void recordMethod(String signature, boolean eligible) {
        bump(perClass, ownerOf(signature), eligible, false);
        bump(perPackage, packageOf(signature), eligible, false);
        totalMethods++;
        if (eligible) eligibleMethods++;
    }

    public void markEquivalent(String signature) { equivalencePassed.add(signature); }
    public void markNotEquivalent(String signature) { equivalenceFailed.add(signature); }

    private static void bump(Map<String, Entry> map, String key, boolean eligible, boolean transformed) {
        Entry entry = map.computeIfAbsent(key, ignored -> new Entry());
        entry.total++;
        if (eligible) entry.eligible++;
        if (transformed) entry.transformed++;
    }

    static String ownerOf(String signature) {
        int arrow = signature.indexOf("->");
        String owner = arrow > 0 ? signature.substring(0, arrow) : signature;
        if (owner.startsWith("L")) owner = owner.substring(1);
        if (owner.endsWith(";")) owner = owner.substring(0, owner.length() - 1);
        int slash = owner.lastIndexOf('/');
        return slash >= 0 ? owner.substring(slash + 1) : owner;
    }

    static String packageOf(String signature) {
        int arrow = signature.indexOf("->");
        String owner = arrow > 0 ? signature.substring(0, arrow) : signature;
        if (owner.startsWith("L")) owner = owner.substring(1);
        int slash = owner.lastIndexOf('/');
        return slash >= 0 ? owner.substring(0, slash).replace('/', '.') : "<default>";
    }

    public int getTransformedVm() { return transformedVm; }
    public int getTransformedVm4() { return transformedVm4; }
    public int getTransformedTotal() { return transformedVm + transformedVm4; }
    public int getEligibleMethods() { return eligibleMethods; }
    public int getTotalMethods() { return totalMethods; }
    public int getUnsupportedTotal() { return unsupportedReasons.values().stream().mapToInt(Integer::intValue).sum(); }

    /** Coverage ratio over eligible methods. Unsupported methods never inflate it. */
    public double eligibleCoverage() {
        return eligibleMethods == 0 ? 0.0 : (double) getTransformedTotal() / eligibleMethods;
    }

    public JSONObject toJson() {
        JSONObject out = new JSONObject();
        out.put("total_methods", totalMethods);
        out.put("eligible_methods", eligibleMethods);
        out.put("selected_vm", selectedVm);
        out.put("selected_vm4", selectedVm4);
        out.put("transformed_vm", transformedVm);
        out.put("transformed_vm4", transformedVm4);
        out.put("transformed_total", getTransformedTotal());
        out.put("eligible_coverage", Math.round(eligibleCoverage() * 10000.0) / 10000.0);
        out.put("excluded_framework", excludedFramework);
        out.put("excluded_by_rules", excludedByRules);
        out.put("transformation_failures", transformationFailures);
        out.put("compatibility_fallbacks", compatibilityFallbacks);
        out.put("unsupported_total", getUnsupportedTotal());

        JSONObject reasons = new JSONObject();
        unsupportedReasons.forEach(reasons::put);
        out.put("unsupported_reasons", reasons);
        out.put("unsupported_methods", new JSONArray(unsupportedMethods));
        out.put("fallback_details", new JSONArray(fallbackDetails));
        out.put("equivalence_passed", new JSONArray(equivalencePassed));
        out.put("equivalence_failed", new JSONArray(equivalenceFailed));

        out.put("per_class", toEntries(perClass));
        out.put("per_package", toEntries(perPackage));
        return out;
    }

    private static JSONObject toEntries(Map<String, Entry> source) {
        JSONObject out = new JSONObject();
        for (Map.Entry<String, Entry> item : source.entrySet()) {
            JSONObject entry = new JSONObject();
            entry.put("total", item.getValue().total);
            entry.put("eligible", item.getValue().eligible);
            entry.put("transformed", item.getValue().transformed);
            out.put(item.getKey(), entry);
        }
        return out;
    }

    public String toText() {
        return String.format(Locale.US,
                "VM coverage: transformed=%d (classic=%d, vm4=%d) / eligible=%d / total=%d; "
                        + "unsupported=%d, excluded=%d, failures=%d, fallbacks=%d, coverage=%.2f%%",
                getTransformedTotal(), transformedVm, transformedVm4, eligibleMethods, totalMethods,
                getUnsupportedTotal(), excludedFramework + excludedByRules, transformationFailures,
                compatibilityFallbacks, eligibleCoverage() * 100.0);
    }

    public void write(File output) throws IOException {
        output.getParentFile().mkdirs();
        Files.write(output.toPath(), toJson().toString(2).getBytes(StandardCharsets.UTF_8));
    }
}
