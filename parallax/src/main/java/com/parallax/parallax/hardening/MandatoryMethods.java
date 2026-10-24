package com.parallax.parallax.hardening;

import com.parallax.parallax.util.LogUtils;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Build-time gate for caller-declared critical methods.
 *
 * The operator lists canonical signatures (one per line, same syntax as
 * --high-value-methods). After VM routing and DPT extraction every listed method must be
 * covered by at least one of those two layers, otherwise the whole build fails instead of
 * silently shipping an unprotected critical routine.
 */
public final class MandatoryMethods {

    private static volatile Set<String> required = Collections.emptySet();
    private static final Set<String> verifiedVm = ConcurrentHashMap.newKeySet();
    private static final Set<String> dptProtected = ConcurrentHashMap.newKeySet();

    private MandatoryMethods() {
    }

    public static void load(File file) throws IOException {
        if (file == null) {
            required = Collections.emptySet();
            return;
        }
        if (!file.isFile()) {
            throw new IOException("Mandatory methods file not found: " + file.getAbsolutePath());
        }
        Set<String> loaded = new LinkedHashSet<>();
        for (String raw : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (!line.isEmpty() && !line.startsWith("#")) {
                loaded.add(line);
            }
        }
        if (loaded.isEmpty()) {
            throw new IOException("Mandatory methods file is empty: " + file.getAbsolutePath());
        }
        required = Collections.unmodifiableSet(loaded);
        LogUtils.info("Mandatory method gate armed: %d signature(s)", loaded.size());
    }

    public static boolean active() {
        return !required.isEmpty();
    }

    /** Clears per-build routed/protected evidence but keeps the loaded requirement list. */
    public static void beginBuild() {
        verifiedVm.clear();
        dptProtected.clear();
    }

    /**
     * Records VM evidence only after a transformer returned programs and the sealed
     * payload was written. Selected rules are deliberately not evidence: a candidate can
     * be selected and still fail conversion.
     */
    public static void recordVmVerified(String signature) {
        if (signature != null && !signature.isEmpty()) {
            verifiedVm.add(signature);
        }
    }

    public static void recordVmVerified(Collection<String> signatures) {
        if (signatures == null) {
            return;
        }
        for (String signature : signatures) {
            recordVmVerified(signature);
        }
    }

    public static void recordDpt(String signature) {
        if (signature != null && !signature.isEmpty()) {
            dptProtected.add(signature);
        }
    }

    /**
     * Fails the build when any required signature is covered by neither layer.
     */
    public static void verify() throws IOException {
        if (!active()) {
            return;
        }
        List<String> missing = new ArrayList<>();
        for (String signature : required) {
            if (covers(dptProtected, signature) || covers(verifiedVm, signature)) {
                continue;
            }
            missing.add(signature);
        }
        if (!missing.isEmpty()) {
            String detail = String.join(", ", missing);
            ProtectionReport.getInstance().addAudit("mandatory-methods", false, detail);
            throw new IOException("Mandatory method protection failed; the build would ship these "
                    + "methods unprotected: " + detail);
        }
        ProtectionReport.getInstance().addAudit("mandatory-methods", true,
                required.size() + " signature(s) covered by VM or DPT");
        LogUtils.info("Mandatory method gate passed: %d signature(s)", required.size());
    }

    private static boolean covers(Set<String> evidence, String required) {
        if (evidence.contains(required)) {
            return true;
        }
        for (String concrete : evidence) {
            if (globMatches(required, concrete) || globMatches(concrete, required)) {
                return true;
            }
        }
        return false;
    }

    private static boolean globMatches(String glob, String value) {
        StringBuilder regex = new StringBuilder("^");
        for (int i = 0; i < glob.length(); i++) {
            char ch = glob.charAt(i);
            if (ch == '*') {
                regex.append(".*");
            } else if (ch == '?') {
                regex.append('.');
            } else {
                regex.append(Pattern.quote(String.valueOf(ch)));
            }
        }
        regex.append('$');
        return value.matches(regex.toString());
    }
}
