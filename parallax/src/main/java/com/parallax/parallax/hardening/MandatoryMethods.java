package com.parallax.parallax.hardening;

import com.parallax.parallax.dex.HighValueVmTransformer;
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
    private static final Set<String> vmPatterns = ConcurrentHashMap.newKeySet();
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
        vmPatterns.clear();
        dptProtected.clear();
    }

    public static void recordVm(Collection<HighValueVmTransformer.Rule> rules) {
        if (!active() || rules == null) {
            return;
        }
        for (HighValueVmTransformer.Rule rule : rules) {
            if (rule.getSource() != null) {
                vmPatterns.add(rule.getSource());
            }
        }
    }

    public static void recordDpt(String signature) {
        if (active() && signature != null) {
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
            if (dptProtected.contains(signature) || matchesAny(vmPatterns, signature)) {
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

    private static boolean matchesAny(Set<String> patterns, String signature) {
        for (String pattern : patterns) {
            if (globMatches(pattern, signature)) {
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
