package com.parallax.parallax.dex;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import com.parallax.parallax.config.ProtectRules;

import java.io.File;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Zero-configuration critical-method analyzer.
 *
 * The analyzer is deliberately structural. Method names are used only for public Android
 * lifecycle contracts (which applications cannot rename) and as a weak tie-breaker; the
 * actual decision is driven by bytecode, API references, string constants, call-graph
 * reachability and control-flow shape. That keeps the result useful for Kotlin, multidex
 * and obfuscated applications whose method names are meaningless.
 */
public final class AutoCriticalAnalyzer {

    public enum Confidence {
        HIGH(0), MEDIUM(1), LOW(2), EXCLUDED(3);

        private final int rank;

        Confidence(int rank) {
            this.rank = rank;
        }

        public int rank() {
            return rank;
        }
    }

    public static final class Candidate {
        private final String signature;
        private final Confidence confidence;
        private final int score;
        private final int instructionCount;
        private final int branchCount;
        private final int arithmeticCount;
        private final int callCount;
        private final int tryBlockCount;
        private final boolean entryPoint;
        private final boolean reachableFromEntry;
        private final boolean sensitiveCallChain;
        private final boolean cryptoApi;
        private final boolean networkApi;
        private final boolean validationApi;
        private final boolean jni;
        private final boolean sensitiveLiteral;
        private final boolean obfuscatedName;
        private final List<String> reasons;
        private final Method method;

        private Candidate(String signature, Confidence confidence, int score,
                          int instructionCount, int branchCount, int arithmeticCount,
                          int callCount, int tryBlockCount, boolean entryPoint,
                          boolean reachableFromEntry, boolean sensitiveCallChain,
                          boolean cryptoApi, boolean networkApi, boolean validationApi,
                          boolean jni, boolean sensitiveLiteral, boolean obfuscatedName,
                          List<String> reasons, Method method) {
            this.signature = signature;
            this.confidence = confidence;
            this.score = score;
            this.instructionCount = instructionCount;
            this.branchCount = branchCount;
            this.arithmeticCount = arithmeticCount;
            this.callCount = callCount;
            this.tryBlockCount = tryBlockCount;
            this.entryPoint = entryPoint;
            this.reachableFromEntry = reachableFromEntry;
            this.sensitiveCallChain = sensitiveCallChain;
            this.cryptoApi = cryptoApi;
            this.networkApi = networkApi;
            this.validationApi = validationApi;
            this.jni = jni;
            this.sensitiveLiteral = sensitiveLiteral;
            this.obfuscatedName = obfuscatedName;
            this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
            this.method = method;
        }

        public String getSignature() { return signature; }
        public Confidence getConfidence() { return confidence; }
        public int getScore() { return score; }
        public int getInstructionCount() { return instructionCount; }
        public int getBranchCount() { return branchCount; }
        public int getArithmeticCount() { return arithmeticCount; }
        public int getCallCount() { return callCount; }
        public int getTryBlockCount() { return tryBlockCount; }
        public boolean isEntryPoint() { return entryPoint; }
        public boolean isReachableFromEntry() { return reachableFromEntry; }
        public boolean isSensitiveCallChain() { return sensitiveCallChain; }
        public boolean isCryptoApi() { return cryptoApi; }
        public boolean isNetworkApi() { return networkApi; }
        public boolean isValidationApi() { return validationApi; }
        public boolean isJni() { return jni; }
        public boolean isSensitiveLiteral() { return sensitiveLiteral; }
        public boolean isObfuscatedName() { return obfuscatedName; }
        public List<String> getReasons() { return reasons; }
        public Method getMethod() { return method; }
    }

    public static final class Analysis {
        private final List<Candidate> candidates;
        private final Map<String, Candidate> bySignature;
        private final Map<Confidence, Integer> confidenceCounts;
        private final Map<String, Integer> reasonCounts;
        private final int totalMethods;
        private final int excludedMethods;

        private Analysis(List<Candidate> candidates, Map<String, Candidate> bySignature,
                         Map<Confidence, Integer> confidenceCounts,
                         Map<String, Integer> reasonCounts,
                         int totalMethods, int excludedMethods) {
            this.candidates = Collections.unmodifiableList(candidates);
            this.bySignature = Collections.unmodifiableMap(bySignature);
            this.confidenceCounts = Collections.unmodifiableMap(confidenceCounts);
            this.reasonCounts = Collections.unmodifiableMap(reasonCounts);
            this.totalMethods = totalMethods;
            this.excludedMethods = excludedMethods;
        }

        public List<Candidate> getCandidates() { return candidates; }
        public Candidate get(String signature) { return bySignature.get(signature); }
        public int count(Confidence confidence) {
            return confidenceCounts.getOrDefault(confidence, 0);
        }
        public Map<String, Integer> getReasonCounts() { return reasonCounts; }
        public int getTotalMethods() { return totalMethods; }
        public int getExcludedMethods() { return excludedMethods; }
        public int getAnalyzedMethods() { return totalMethods - excludedMethods; }
    }

    private static final class Node {
        final String signature;
        final String definingClass;
        final String methodName;
        final Method method;
        final List<String> called = new ArrayList<>();
        final LinkedHashSet<String> reasons = new LinkedHashSet<>();
        final int instructionCount;
        final int branchCount;
        final int arithmeticCount;
        final int tryBlockCount;
        final boolean obfuscatedName;
        final boolean cryptoApi;
        final boolean networkApi;
        final boolean validationApi;
        final boolean jni;
        final boolean sensitiveLiteral;
        boolean entryPoint;
        boolean reachableFromEntry;
        boolean sensitiveCallChain;
        int score;

        Node(String signature, String definingClass, String methodName, Method method,
             int instructionCount, int branchCount, int arithmeticCount, int tryBlockCount,
             boolean obfuscatedName, boolean cryptoApi, boolean networkApi,
             boolean validationApi, boolean jni, boolean sensitiveLiteral) {
            this.signature = signature;
            this.definingClass = definingClass;
            this.methodName = methodName;
            this.method = method;
            this.instructionCount = instructionCount;
            this.branchCount = branchCount;
            this.arithmeticCount = arithmeticCount;
            this.tryBlockCount = tryBlockCount;
            this.obfuscatedName = obfuscatedName;
            this.cryptoApi = cryptoApi;
            this.networkApi = networkApi;
            this.validationApi = validationApi;
            this.jni = jni;
            this.sensitiveLiteral = sensitiveLiteral;
        }

        void reason(String reason) {
            if (reason != null && !reason.isEmpty()) reasons.add(reason);
        }
    }

    private static final Set<String> ENTRY_NAMES = new HashSet<>();
    private static final Set<String> COMPONENT_BASES = new HashSet<>();
    private static final String[] CRYPTO_CLASS_HINTS = {
            "javax/crypto/", "java/security/", "javax/security/",
            "org/bouncycastle/", "org/spongycastle/", "com/google/crypto/",
            "android/security/keystore/", "androidx/security/crypto/"
    };
    private static final String[] NETWORK_CLASS_HINTS = {
            "java/net/", "javax/net/", "okhttp3/", "okhttp/", "retrofit2/",
            "apache/http/", "android/webkit/", "com/android/volley/",
            "java/net/HttpURLConnection", "java/net/Socket", "java/net/URL"
    };
    private static final String[] SENSITIVE_LITERALS = {
            "token", "secret", "password", "passwd", "license", "licence",
            "apikey", "api_key", "authorization", "bearer", "jwt", "oauth",
            "nonce", "salt", "hmac", "aes", "rsa", "sha-", "sha256", "sha1",
            "md5", "-----begin", "device_id", "deviceid", "session",
            "entitlement", "premium", "vip", "receipt", "integrity"
    };
    private static final String[] NAME_HINTS = {
            "auth", "verify", "valid", "license", "licence", "token", "secret",
            "sign", "signature", "hash", "crypt", "cipher", "key", "security",
            "check", "guard", "access", "permission", "integrity", "login",
            "session", "nonce", "salt", "tamper", "debug", "emulator", "root",
            "hook", "frida", "xposed", "proxy", "receipt", "purchase", "premium"
    };

    static {
        Collections.addAll(ENTRY_NAMES,
                "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy",
                "onRestart", "onAttach", "onCreateView", "onViewCreated",
                "onActivityResult", "onNewIntent", "onReceive", "onBind",
                "onStartCommand", "onHandleIntent", "onHandleWork", "doWork",
                "handleMessage", "run", "call", "main", "onClick", "onLongClick",
                "onTouch", "invoke");
        Collections.addAll(COMPONENT_BASES,
                "Landroid/app/Activity;", "Landroid/app/Application;",
                "Landroid/app/Service;", "Landroid/app/IntentService;",
                "Landroid/content/BroadcastReceiver;", "Landroid/content/ContentProvider;",
                "Landroid/app/Fragment;", "Landroidx/fragment/app/Fragment;",
                "Landroidx/fragment/app/FragmentActivity;",
                "Landroidx/appcompat/app/AppCompatActivity;",
                "Landroidx/activity/ComponentActivity;",
                "Landroid/app/backup/BackupAgent;",
                "Landroid/inputmethodservice/InputMethodService;",
                "Landroid/accessibilityservice/AccessibilityService;",
                "Landroid/service/notification/NotificationListenerService;",
                "Landroid/app/job/JobService;", "Landroidx/work/Worker;",
                "Ljava/lang/Thread;", "Ljava/lang/Runnable;",
                "Ljava/util/concurrent/Callable;", "Landroid/os/Handler$Callback;",
                "Landroid/view/View$OnClickListener;", "Landroid/view/View$OnTouchListener;",
                "Landroid/view/View$OnLongClickListener;");
    }

    private AutoCriticalAnalyzer() {
    }

    public static Analysis analyze(List<File> dexFiles) throws IOException {
        Map<String, String> superTypes = new HashMap<>();
        Map<String, List<String>> interfaces = new HashMap<>();
        Map<String, Node> nodes = new LinkedHashMap<>();
        Set<String> seen = new HashSet<>();
        int totalMethods = 0;
        int excludedMethods = 0;

        for (File dexFile : dexFiles) {
            DexBackedDexFile dex = DexFileFactory.loadDexFile(dexFile, Opcodes.getDefault());
            for (ClassDef classDef : dex.getClasses()) {
                String type = classDef.getType();
                superTypes.put(type, classDef.getSuperclass());
                interfaces.put(type, copyInterfaces(classDef));

                boolean excluded = isExcluded(classDef);
                for (Method method : classDef.getMethods()) {
                    totalMethods++;
                    if (excluded || method.getImplementation() == null) {
                        excludedMethods++;
                        continue;
                    }
                    String signature = signatureOf(method);
                    if (!seen.add(signature)) {
                        continue;
                    }
                    Node node = inspect(method, signature);
                    if (node != null) {
                        nodes.put(signature, node);
                    }
                }
            }
        }

        Map<String, Boolean> componentMemo = new HashMap<>();
        for (Node node : nodes.values()) {
            node.entryPoint = isEntryPoint(node, superTypes, interfaces, componentMemo);
            if (node.entryPoint) {
                node.reason("entry-point");
            }
        }

        Map<String, List<String>> adjacency = new HashMap<>();
        Map<String, List<String>> reverse = new HashMap<>();
        for (Node node : nodes.values()) {
            List<String> targets = new ArrayList<>();
            for (String called : node.called) {
                if (nodes.containsKey(called) && !called.equals(node.signature)) {
                    targets.add(called);
                    reverse.computeIfAbsent(called, key -> new ArrayList<>()).add(node.signature);
                }
            }
            adjacency.put(node.signature, targets);
        }

        Set<String> reachable = new HashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        for (Node node : nodes.values()) {
            if (node.entryPoint) {
                reachable.add(node.signature);
                queue.add(node.signature);
            }
        }
        while (!queue.isEmpty()) {
            String current = queue.removeFirst();
            for (String next : adjacency.getOrDefault(current, Collections.emptyList())) {
                if (reachable.add(next)) {
                    queue.addLast(next);
                }
            }
        }
        for (Node node : nodes.values()) {
            node.reachableFromEntry = reachable.contains(node.signature);
            if (node.reachableFromEntry && !node.entryPoint) {
                node.reason("call-graph");
            }
        }

        Set<String> sensitiveSeeds = new HashSet<>();
        for (Node node : nodes.values()) {
            if (node.cryptoApi || node.jni || node.networkApi || node.validationApi) {
                sensitiveSeeds.add(node.signature);
            }
        }
        Set<String> sensitiveNear = new HashSet<>(sensitiveSeeds);
        queue.addAll(sensitiveSeeds);
        for (int depth = 0; depth < 2 && !queue.isEmpty(); depth++) {
            int layer = queue.size();
            for (int i = 0; i < layer; i++) {
                String current = queue.removeFirst();
                for (String caller : reverse.getOrDefault(current, Collections.emptyList())) {
                    if (sensitiveNear.add(caller)) {
                        queue.addLast(caller);
                    }
                }
            }
        }
        for (Node node : nodes.values()) {
            node.sensitiveCallChain = sensitiveNear.contains(node.signature);
            if (node.sensitiveCallChain && sensitiveSeeds.contains(node.signature) == false) {
                node.reason("sensitive-call-chain");
            }
        }

        List<Candidate> candidates = new ArrayList<>();
        Map<String, Candidate> bySignature = new HashMap<>();
        Map<Confidence, Integer> counts = new HashMap<>();
        Map<String, Integer> reasonCounts = new TreeMap<>();
        for (Node node : nodes.values()) {
            node.score = score(node);
            Confidence confidence = confidence(node);
            if (node.instructionCount >= 24) node.reason("large-method");
            if (node.branchCount >= 2) node.reason("complex-branches");
            if (node.tryBlockCount > 0) node.reason("try-catch");
            if (node.obfuscatedName) node.reason("obfuscated-name");
            addApiReasons(node);
            Candidate candidate = new Candidate(node.signature, confidence, node.score,
                    node.instructionCount, node.branchCount, node.arithmeticCount,
                    node.called.size(), node.tryBlockCount, node.entryPoint,
                    node.reachableFromEntry, node.sensitiveCallChain, node.cryptoApi,
                    node.networkApi, node.validationApi, node.jni, node.sensitiveLiteral,
                    node.obfuscatedName, new ArrayList<>(node.reasons), node.method);
            candidates.add(candidate);
            bySignature.put(candidate.getSignature(), candidate);
            counts.merge(confidence, 1, Integer::sum);
            for (String reason : candidate.getReasons()) {
                reasonCounts.merge(reason, 1, Integer::sum);
            }
        }

        candidates.sort(Comparator
                .comparingInt((Candidate c) -> c.getConfidence().rank())
                .thenComparing(Comparator.comparingInt(Candidate::getScore).reversed())
                .thenComparing(Candidate::getSignature));

        return new Analysis(candidates, bySignature, counts, reasonCounts,
                totalMethods, excludedMethods);
    }

    private static Node inspect(Method method, String signature) {
        MethodImplementation impl = method.getImplementation();
        if (impl == null) {
            return null;
        }

        String definingClass = method.getDefiningClass();
        String methodName = method.getName();
        String classLower = definingClass.toLowerCase(Locale.US);
        String nameLower = methodName.toLowerCase(Locale.US);
        boolean obfuscated = isObfuscatedName(methodName);

        int instructionCount = 0;
        int branchCount = 0;
        int arithmeticCount = 0;
        boolean crypto = false;
        boolean network = false;
        boolean validation = false;
        boolean jni = (method.getAccessFlags() & AccessFlags.NATIVE.getValue()) != 0;
        boolean sensitiveLiteral = false;
        List<String> called = new ArrayList<>();

        for (Instruction instruction : impl.getInstructions()) {
            instructionCount++;
            Opcode opcode = instruction.getOpcode();
            if (AutomaticVmSelector.isBranch(opcode)) {
                branchCount++;
            }
            if (isSwitch(opcode)) {
                branchCount++;
            }
            if (AutomaticVmSelector.isArithmetic(opcode)) {
                arithmeticCount++;
            }
            if (!(instruction instanceof ReferenceInstruction)) {
                continue;
            }
            Reference reference = ((ReferenceInstruction) instruction).getReference();
            if (reference instanceof MethodReference) {
                MethodReference methodRef = (MethodReference) reference;
                called.add(signatureOf(methodRef));
                String targetClass = methodRef.getDefiningClass().toLowerCase(Locale.US);
                String targetName = methodRef.getName().toLowerCase(Locale.US);
                crypto |= containsAny(targetClass, CRYPTO_CLASS_HINTS)
                        || containsAny(targetName, "cipher", "digest", "hmac", "aes",
                        "rsa", "sha1", "sha256", "signature", "keystore", "secretkey");
                network |= containsAny(targetClass, NETWORK_CLASS_HINTS)
                        || containsAny(targetName, "http", "socket", "ssl", "urlconnection");
                validation |= containsAny(targetName, "isequal", "verify", "validate",
                        "authenticate", "checksignature", "isvalid");
                if (("java/lang/System".equals(targetClass)
                        && ("loadlibrary".equals(targetName) || "load".equals(targetName)))
                        || ("java/lang/Runtime".equals(targetClass)
                        && ("loadlibrary".equals(targetName) || "load".equals(targetName)))) {
                    jni = true;
                }
            } else if (reference instanceof FieldReference) {
                String targetClass = ((FieldReference) reference)
                        .getDefiningClass().toLowerCase(Locale.US);
                String targetName = ((FieldReference) reference).getName().toLowerCase(Locale.US);
                crypto |= containsAny(targetClass, CRYPTO_CLASS_HINTS);
                sensitiveLiteral |= containsAny(targetName, SENSITIVE_LITERALS);
            } else if (reference instanceof StringReference) {
                String value = ((StringReference) reference).getString().toLowerCase(Locale.US);
                sensitiveLiteral |= containsAny(value, SENSITIVE_LITERALS);
            } else if (reference instanceof TypeReference) {
                String value = ((TypeReference) reference).getType().toLowerCase(Locale.US);
                crypto |= containsAny(value, CRYPTO_CLASS_HINTS);
                network |= containsAny(value, NETWORK_CLASS_HINTS);
            }
        }

        Node node = new Node(signature, definingClass, methodName, method,
                instructionCount, branchCount, arithmeticCount,
                impl.getTryBlocks().size(), obfuscated, crypto, network, validation,
                jni, sensitiveLiteral);
        if (crypto) node.reason("crypto-api");
        if (network) node.reason("network-api");
        if (validation) node.reason("validation-api");
        if (jni) node.reason("jni");
        if (sensitiveLiteral) node.reason("sensitive-literal");
        if (!obfuscated && containsAny(nameLower, NAME_HINTS)) {
            node.reason("name-hint");
        } else if (!obfuscated && containsAny(classLower, NAME_HINTS)) {
            node.reason("name-hint");
        }
        node.called.addAll(called);
        return node;
    }

    private static void addApiReasons(Node node) {
        boolean structural = node.branchCount >= 2 || node.tryBlockCount > 0
                || node.instructionCount >= 24;
        if ((node.cryptoApi || node.jni)
                && (node.entryPoint || node.reachableFromEntry || structural
                || node.networkApi || node.validationApi || node.sensitiveLiteral)) {
            node.reason("high-value-security");
        }
        if (structural) {
            node.reason("control-flow-complexity");
        }
    }

    private static Confidence confidence(Node node) {
        boolean structural = node.branchCount >= 2 || node.tryBlockCount > 0
                || node.instructionCount >= 24;
        boolean contextual = node.entryPoint || node.reachableFromEntry
                || structural || node.sensitiveCallChain;

        if (node.cryptoApi || node.jni) {
            return Confidence.HIGH;
        }
        if (node.networkApi && (contextual || node.sensitiveLiteral)) {
            return Confidence.HIGH;
        }
        if (node.validationApi && node.reasons.contains("name-hint") && contextual) {
            return Confidence.HIGH;
        }
        if (contextual || node.networkApi || node.validationApi
                || node.sensitiveLiteral || node.reasons.contains("name-hint")) {
            return Confidence.MEDIUM;
        }
        return Confidence.LOW;
    }

    private static int score(Node node) {
        int score = node.instructionCount
                + node.branchCount * 8
                + node.arithmeticCount * 2
                + node.called.size() * 2;
        if (node.entryPoint) score += 25;
        if (node.reachableFromEntry) score += 10;
        if (node.sensitiveCallChain) score += 10;
        if (node.cryptoApi) score += 45;
        if (node.jni) score += 45;
        if (node.networkApi) score += 25;
        if (node.validationApi) score += 20;
        if (node.sensitiveLiteral) score += 15;
        if (node.reasons.contains("name-hint")) score += 5;
        return score;
    }

    private static boolean isEntryPoint(Node node, Map<String, String> superTypes,
                                        Map<String, List<String>> interfaces,
                                        Map<String, Boolean> memo) {
        String name = node.methodName;
        if ("main".equals(name)
                && (node.method.getAccessFlags() & AccessFlags.STATIC.getValue()) != 0) {
            return true;
        }
        if ("<clinit>".equals(name)) {
            return true;
        }
        if (!ENTRY_NAMES.contains(name)) {
            return false;
        }
        return isComponentType(node.definingClass, superTypes, interfaces, memo, new HashSet<>());
    }

    private static boolean isComponentType(String type, Map<String, String> superTypes,
                                           Map<String, List<String>> interfaces,
                                           Map<String, Boolean> memo, Set<String> visiting) {
        if (type == null) {
            return false;
        }
        Boolean cached = memo.get(type);
        if (cached != null) {
            return cached;
        }
        if (COMPONENT_BASES.contains(type)) {
            memo.put(type, true);
            return true;
        }
        if (!visiting.add(type)) {
            return false;
        }
        boolean component = false;
        String superType = superTypes.get(type);
        if (superType != null && isComponentType(superType, superTypes, interfaces, memo, visiting)) {
            component = true;
        }
        if (!component) {
            for (String iface : interfaces.getOrDefault(type, Collections.emptyList())) {
                if (isComponentType(iface, superTypes, interfaces, memo, visiting)) {
                    component = true;
                    break;
                }
            }
        }
        visiting.remove(type);
        memo.put(type, component);
        return component;
    }

    private static boolean isExcluded(ClassDef classDef) {
        String type = classDef.getType();
        if (type.startsWith("Landroid/") || type.startsWith("Landroidx/")
                || type.startsWith("Ljava/") || type.startsWith("Ljavax/")
                || type.startsWith("Lsun/") || type.startsWith("Lkotlin/")
                || type.startsWith("Lkotlinx/") || type.startsWith("Lcom/google/")
                || type.startsWith("Lokhttp3/") || type.startsWith("Lokio/")
                || type.startsWith("Lorg/apache/") || type.startsWith("Lorg/json/")
                || type.startsWith("Lorg/intellij/")) {
            return true;
        }
        return ProtectRules.getInstance().matchRules(type);
    }

    private static boolean isObfuscatedName(String name) {
        if (name == null || name.isEmpty()) {
            return true;
        }
        if (name.length() <= 2) {
            return true;
        }
        return name.matches("[a-z][0-9]?");
    }

    private static boolean isSwitch(Opcode opcode) {
        return opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH
                || opcode == Opcode.PACKED_SWITCH_PAYLOAD || opcode == Opcode.SPARSE_SWITCH_PAYLOAD;
    }

    private static boolean containsAny(String value, String... needles) {
        for (String needle : needles) {
            if (value.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> copyInterfaces(ClassDef classDef) {
        List<String> result = new ArrayList<>();
        for (String iface : classDef.getInterfaces()) {
            result.add(iface);
        }
        return result;
    }

    private static String signatureOf(Method method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence type : method.getParameterTypes()) {
            out.append(type);
        }
        return out.append(')').append(method.getReturnType()).toString();
    }

    private static String signatureOf(MethodReference method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        for (CharSequence type : method.getParameterTypes()) {
            out.append(type);
        }
        return out.append(')').append(method.getReturnType()).toString();
    }
}
