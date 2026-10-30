package com.parallax.parallax.dex;

import com.parallax.parallax.config.Const;
import com.parallax.parallax.hardening.MandatoryMethods;
import com.parallax.parallax.hardening.ProtectionReport;
import com.parallax.parallax.util.LogUtils;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.Method;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Build-process coordinator for automatic classic-VM and four-layer-VM protection. */
public final class HighValueVmCoordinator {
    private static final String FIXED_VM_BRIDGE_SIG = "LParallax/Enc/CrackWarTeamMC;";
    private static final int VM4_ID_BASE = 0x40000001;
    private static final String VM4_ASSET = "Parallax.vm";
    private static final String CLASSIC_VM_ASSET = "Parallax.vmc";
    private static final String REF_VM_ASSET = "Parallax.vmr";

    private static volatile String rulesPath;
    private static volatile boolean fullCoverage;
    private static volatile boolean autoCriticalStrict;
    private static volatile AutoCriticalAnalyzer.Analysis lastAnalysis;
    private static boolean prepared;

    private HighValueVmCoordinator() {}

    public static synchronized void setRulesPath(String value) {
        rulesPath = value == null || value.trim().isEmpty() ? null : value.trim();
        prepared = false;
    }

    /** One-way builds route every VM-eligible method, not just the top 96. */
    public static synchronized void setFullCoverage(boolean value) {
        fullCoverage = value;
        prepared = false;
    }

    /** True only for the legacy explicit-rules switch; automatic APK routing is always on. */
    public static boolean isEnabled() {
        return rulesPath != null;
    }

    public static String getRulesPath() {
        return rulesPath;
    }

    public static synchronized void setAutoCriticalStrict(boolean value) {
        autoCriticalStrict = value;
    }

    public static boolean isAutoCriticalStrict() {
        return autoCriticalStrict;
    }

    public static AutoCriticalAnalyzer.Analysis getLastAnalysis() {
        return lastAnalysis;
    }

    private static List<String> signatures(List<HighValueVmTransformer.Program> programs) {
        List<String> signatures = new ArrayList<>(programs.size());
        for (HighValueVmTransformer.Program program : programs) {
            if (program.getSignature() != null) {
                signatures.add(program.getSignature());
            }
        }
        return signatures;
    }

    /**
     * Runs at the APK pipeline's pre-hollowing choke point. With explicit rules we preserve
     * the old fail-closed behavior and route every selected method to VM4. Without rules the
     * selector automatically splits verifier-safe methods between classic VM and VM4.
     *
     * AAB calls KeyUtils before its DEX workspace exists; zero-config mode therefore returns
     * quietly when no unpacked APK DEX is present. Explicit mode remains APK-only and strict.
     */
    public static synchronized int prepareCurrentWorkspace(byte[] encKey) throws IOException {
        if (prepared) return 0;
        if (encKey == null || encKey.length != 16) {
            throw new IOException("High-value VM requires the 16-byte APK build key");
        }

        boolean explicit = isEnabled();
        File workspace = new File(Const.ROOT_OF_OUT_DIR, "parallaxOut-" + Const.RANDOM_DIR_NAME);
        if (!workspace.isDirectory()) {
            if (explicit) throw new IOException("High-value VM workspace is not ready: " + workspace);
            return 0;
        }

        File[] candidates = workspace.listFiles(file -> file.isFile()
                && file.getName().matches("classes\\d*\\.dex"));
        if (candidates == null || candidates.length == 0) {
            if (explicit) {
                throw new IOException("High-value VM enabled but APK workspace contains no DEX files");
            }
            return 0;
        }

        List<File> dexFiles = new ArrayList<>(Arrays.asList(candidates));
        dexFiles.sort(Comparator.comparing(File::getName));
        lastAnalysis = null;
        ProtectionReport.getInstance().setAutoCritical(null, autoCriticalStrict);
        return explicit
                ? prepareExplicitVm4(workspace, dexFiles, encKey)
                : prepareAutomaticMixed(workspace, dexFiles, encKey);
    }

    private static int prepareExplicitVm4(File workspace, List<File> dexFiles, byte[] encKey)
            throws IOException {
        List<HighValueVmTransformer.Rule> rules = HighValueVmTransformer.loadRules(rulesPath);
        List<HighValueVmTransformer.Program> programs = new ArrayList<>();
        int nextId = VM4_ID_BASE;

        for (File dex : dexFiles) {
            File rewritten = new File(dex.getAbsolutePath() + ".pvm4.dex");
            try {
                HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                        dex, rewritten, rules, nextId, FIXED_VM_BRIDGE_SIG);
                nextId = result.getNextMethodId();
                programs.addAll(result.getPrograms());
                if (!result.getPrograms().isEmpty()) {
                    Files.move(rewritten.toPath(), dex.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(rewritten.toPath());
            }
        }

        HighValueVmTransformer.verifyAllRulesMatched(rules);
        if (programs.isEmpty()) {
            throw new IOException("High-value VM was enabled but no methods were converted");
        }

        File assets = ensureAssets(workspace);
        HighValueVmFourLayerCodec.writeEncryptedPayload(new File(assets, VM4_ASSET), programs, encKey);
        Files.deleteIfExists(new File(assets, CLASSIC_VM_ASSET).toPath());
        List<String> verified = signatures(programs);
        MandatoryMethods.recordVmVerified(verified);
        ProtectionReport.getInstance().recordVmSignatures(verified);
        ProtectionReport.getInstance().setVmCoverage(
                programs.size(), programs.size(), verified.size(), 0, 0);
        prepared = true;
        LogUtils.info("Explicit high-value VM4 prepared before DPT extraction: %d method(s)",
                programs.size());
        return programs.size();
    }

    private static int prepareAutomaticMixed(File workspace, List<File> dexFiles, byte[] encKey)
            throws IOException {
        AutomaticVmSelector.Selection selection;
        try {
            selection = AutomaticVmSelector.select(dexFiles, fullCoverage);
        } catch (IOException | RuntimeException failure) {
            if (autoCriticalStrict) {
                throw new IOException("Strict auto-critical analysis failed", failure);
            }
            ProtectionReport.getInstance().addVmFallback("all",
                    "automatic analyzer failed: " + failure.getMessage());
            LogUtils.warn("Automatic critical analyzer failed; DPT fallback retained: %s",
                    failure.getMessage());
            prepared = true;
            return 0;
        }
        lastAnalysis = selection.getAnalysis();
        ProtectionReport.getInstance().setAutoCritical(lastAnalysis, autoCriticalStrict);
        if (selection.getSelectedCount() == 0) {
            ProtectionReport.getInstance().addVmFallback("all",
                    "no classic VM-safe methods; reference VM still evaluates the DEX set");
            LogUtils.info("Automatic classic VM routing found no candidates; reference VM will run.");
        }

        List<HighValueVmTransformer.Program> vmPrograms = new ArrayList<>();
        List<HighValueVmTransformer.Program> vm4Programs = new ArrayList<>();
        int nextVmId = 1;
        int nextVm4Id = VM4_ID_BASE;

        for (File dex : dexFiles) {
            File original = new File(dex.getAbsolutePath() + ".auto-vm.orig");
            File vm4Rewritten = new File(dex.getAbsolutePath() + ".auto-vm4.dex");
            File vmRewritten = new File(dex.getAbsolutePath() + ".auto-vm.dex");
            int vmStartSize = vmPrograms.size();
            int vm4StartSize = vm4Programs.size();
            int vmIdBefore = nextVmId;
            int vm4IdBefore = nextVm4Id;
            Files.copy(dex.toPath(), original.toPath(), StandardCopyOption.REPLACE_EXISTING);

            try {
                if (!selection.getVm4Rules().isEmpty()) {
                    HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                            dex, vm4Rewritten, selection.getVm4Rules(), nextVm4Id,
                            FIXED_VM_BRIDGE_SIG);
                    nextVm4Id = result.getNextMethodId();
                    vm4Programs.addAll(result.getPrograms());
                    if (!result.getPrograms().isEmpty()) {
                        Files.move(vm4Rewritten.toPath(), dex.toPath(),
                                StandardCopyOption.REPLACE_EXISTING);
                    }
                }

                if (!selection.getVmRules().isEmpty()) {
                    HighValueVmTransformer.Result result = HighValueVmTransformer.transform(
                            dex, vmRewritten, selection.getVmRules(), nextVmId,
                            FIXED_VM_BRIDGE_SIG);
                    nextVmId = result.getNextMethodId();
                    vmPrograms.addAll(result.getPrograms());
                    if (!result.getPrograms().isEmpty()) {
                        Files.move(vmRewritten.toPath(), dex.toPath(),
                                StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            } catch (IOException automaticFailure) {
                // Automatic mode is deliberately fail-soft per DEX: restore the untouched DEX,
                // discard programs produced for it, and let the normal DPT pipeline protect it.
                Files.copy(original.toPath(), dex.toPath(), StandardCopyOption.REPLACE_EXISTING);
                vmPrograms.subList(vmStartSize, vmPrograms.size()).clear();
                vm4Programs.subList(vm4StartSize, vm4Programs.size()).clear();
                nextVmId = vmIdBefore;
                nextVm4Id = vm4IdBefore;
                ProtectionReport.getInstance().addVmFallback(dex.getName(),
                        automaticFailure.getMessage());
                LogUtils.info("Automatic VM fallback for %s: %s", dex.getName(),
                        automaticFailure.getMessage());
            } finally {
                Files.deleteIfExists(original.toPath());
                Files.deleteIfExists(vm4Rewritten.toPath());
                Files.deleteIfExists(vmRewritten.toPath());
            }
        }

        List<RefVmProgram> refPrograms = new ArrayList<>();
        Set<String> virtualized = new HashSet<>();
        virtualized.addAll(signatures(vmPrograms));
        virtualized.addAll(signatures(vm4Programs));
        int nextRefId = RefVmCompiler.REF_VM_ID_BASE;
        List<File> refDexes = new ArrayList<>();
        List<List<Method>> refSelections = new ArrayList<>();
        int refCandidateCount = 0;
        for (File dex : dexFiles) {
            try {
                DexBackedDexFile parsed = DexFileFactory.loadDexFile(dex, Opcodes.getDefault());
                List<Method> candidates = RefVmCompiler.select(
                        parsed, RefVmCompiler.MAX_PROGRAMS, virtualized);
                refDexes.add(dex);
                refSelections.add(candidates);
                refCandidateCount += candidates.size();
            } catch (IOException | RuntimeException analysisFailure) {
                ProtectionReport.getInstance().addVmFallback(dex.getName(),
                        "reference VM analysis failed: " + analysisFailure.getMessage());
            }
        }

        // Target roughly half of the remaining DEX methods, capped by the program budget.
        int refBudget = Math.min(RefVmCompiler.MAX_PROGRAMS, refCandidateCount / 2);
        for (int i = 0; i < refDexes.size() && refBudget > 0; i++) {
            File dex = refDexes.get(i);
            List<Method> candidates = refSelections.get(i);
            if (candidates.isEmpty()) continue;
            int take = Math.min(refBudget, candidates.size());
            List<Method> chosen = new ArrayList<>(candidates.subList(0, take));
            File rewritten = new File(dex.getAbsolutePath() + ".auto-vmr.dex");
            try {
                RefVmCompiler.Result result = RefVmCompiler.transform(
                        dex, rewritten, chosen, nextRefId, FIXED_VM_BRIDGE_SIG);
                if (!result.getPrograms().isEmpty()) {
                    Files.move(rewritten.toPath(), dex.toPath(),
                            StandardCopyOption.REPLACE_EXISTING);
                    nextRefId = result.getNextId();
                    for (RefVmProgram program : result.getPrograms()) {
                        virtualized.add(program.getSignature());
                        refPrograms.add(program);
                    }
                    refBudget -= result.getPrograms().size();
                }
            } catch (IOException | RuntimeException referenceFailure) {
                ProtectionReport.getInstance().addVmFallback(dex.getName(),
                        "reference VM fell back for this DEX: " + referenceFailure.getMessage());
                LogUtils.info("Reference VM fallback for %s: %s", dex.getName(),
                        referenceFailure.getMessage());
            } finally {
                Files.deleteIfExists(rewritten.toPath());
            }
        }

        int total = vmPrograms.size() + vm4Programs.size() + refPrograms.size();
        if (total == 0) {
            ProtectionReport.getInstance().setVmCoverage(
                    selection.getTotalCount(), selection.getEligibleCount(), 0,
                    selection.getEligibleCount(), Math.max(0,
                            selection.getTotalCount() - selection.getEligibleCount()));
            prepared = true;
            LogUtils.info("Automatic VM routing safely fell back to normal DPT for all candidates.");
            return 0;
        }

        File assets = ensureAssets(workspace);
        File classicPayload = new File(assets, CLASSIC_VM_ASSET);
        File vm4Payload = new File(assets, VM4_ASSET);
        File refPayload = new File(assets, REF_VM_ASSET);
        if (vmPrograms.isEmpty()) Files.deleteIfExists(classicPayload.toPath());
        else HighValueVmTransformer.writeEncryptedPayload(classicPayload, vmPrograms, encKey);
        if (vm4Programs.isEmpty()) Files.deleteIfExists(vm4Payload.toPath());
        else HighValueVmFourLayerCodec.writeEncryptedPayload(vm4Payload, vm4Programs, encKey);
        if (refPrograms.isEmpty()) Files.deleteIfExists(refPayload.toPath());
        else RefVmCodec.writeEncryptedPayload(refPayload, refPrograms, encKey);

        List<String> verified = new ArrayList<>();
        verified.addAll(signatures(vmPrograms));
        verified.addAll(signatures(vm4Programs));
        for (RefVmProgram program : refPrograms) {
            if (program.getSignature() != null) verified.add(program.getSignature());
        }
        MandatoryMethods.recordVmVerified(verified);
        ProtectionReport.getInstance().recordVmSignatures(verified);

        prepared = true;
        int unsupported = Math.max(0, selection.getTotalCount() - selection.getEligibleCount());
        int routed = vmPrograms.size() + vm4Programs.size() + refPrograms.size();
        int totalMethods = selection.getTotalCount();
        int deferred = Math.max(0, selection.getEligibleCount() - routed);
        double coverage = totalMethods == 0 ? 0.0 : (routed * 100.0) / totalMethods;
        ProtectionReport.getInstance().setVmCoverage(
                totalMethods, selection.getEligibleCount(), routed, deferred, unsupported);
        LogUtils.info(
                "Automatic VM routing complete: VM=%d VM4=%d REF=%d routed=%d eligible=%d deferred=%d total=%d unsupported=%d coverage=%.1f%%",
                vmPrograms.size(), vm4Programs.size(), refPrograms.size(), routed,
                selection.getEligibleCount(), deferred, totalMethods, unsupported, coverage);
        if (fullCoverage) {
            LogUtils.info("Full-coverage request: routed=%d eligible=%d deferred=%d unsupported=%d; "
                    + "deferred/unsupported methods stay on DPT until later VM stages land.",
                    routed, selection.getEligibleCount(), deferred, unsupported);
        }
        return total;
    }

    private static File ensureAssets(File workspace) throws IOException {
        File assets = new File(workspace, "assets");
        if (!assets.isDirectory() && !assets.mkdirs()) {
            throw new IOException("Cannot create assets directory for high-value VM payload");
        }
        return assets;
    }
}
