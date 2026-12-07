package com.parallax.parallax.config;

import com.alibaba.fastjson2.annotation.JSONField;
import org.apache.commons.lang3.StringUtils;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class ShellConfig {
    private static final ShellConfig INSTANCE = new ShellConfig();
    private String applicationName;
    private String appComponentFactoryName;

    // Authenticated protection metadata. Independent of optional signature locking.
    @JSONField(name = "config_version")
    private int configVersion = 2;

    @JSONField(name = "protection")
    private ProtectionSettings protectionSettings = ProtectionSettings.forProfile(ProtectionSettings.ULTRA);

    @JSONField(name = "keystore_lock")
    private boolean keystoreLock = false;

    /** Extra accepted certificate digests for rotation / Play App Signing distribution keys. */
    @JSONField(name = "authorized_sign_sha256")
    private List<String> authorizedSignSha256 = new ArrayList<>();

    @JSONField(name = "signature")
    private SignatureConfig signatureConfig;

    @JSONField(name = "shellPkgName")
    private String shellPackageName;

    @JSONField(name = "app_sign_sha256")
    private String appSignSha256;

    @JSONField(name = "dex_sign")
    private String dexSign;

    @JSONField(name = "insns_xor_key")
    private int insnsXorKey;

    // One int, each bit is a switch (1 = disable). See Const.FLAG_DISABLE_*
    @JSONField(name = "risk_check_flags")
    private int riskCheckFlags;

    private ShellConfig() {
    }

    /** Independent instance for configuration parsing, validation and tests. */
    public static ShellConfig newInstance() {
        return new ShellConfig();
    }

    public static class SignatureConfig {
        public String getKeystore() {
            return keystore;
        }

        public void setKeystore(String keystore) {
            this.keystore = keystore;
        }

        public String getAlias() {
            return alias;
        }

        public void setAlias(String alias) {
            this.alias = alias;
        }

        public String getStorePassword() {
            return storePassword;
        }

        public void setStorePassword(String storePassword) {
            this.storePassword = storePassword;
        }

        public String getKeyPassword() {
            return keyPassword;
        }

        public void setKeyPassword(String keyPassword) {
            this.keyPassword = keyPassword;
        }

        @JSONField(name = "keystore")
        private String keystore;
        @JSONField(name = "alias")
        private String alias;
        @JSONField(name = "storepass")
        private String storePassword;
        @JSONField(name = "keypass")
        private String keyPassword;

        public SignatureConfig() {
        }

        /** Never render store/key passwords in logs, error reports or diagnostics. */
        @Override
        public String toString() {
            return "{keystore=" + (keystore == null ? "<none>" : "<configured>")
                    + ", alias=" + (alias == null ? "<none>" : alias)
                    + ", storepass=<redacted>, keypass=<redacted>}";
        }
    }

    public String getShellPackageName() {
        return shellPackageName;
    }

    public void setShellPackageName(String shellPackageName) {
        this.shellPackageName = shellPackageName;
    }

    public void init(String shellPackageName) {
        ShellConfig shellConfig = getInstance();
        shellConfig.setShellPackageName(shellPackageName);
        init(shellConfig);
    }

    public void init(ShellConfig shellConfig) {
        // Runtime bootstrap names are an ABI, not a user-configurable cosmetic value.
        // Force one namespace so stale protect-config files cannot write an Application
        // class that is absent from the release shell DEX.
        this.shellPackageName = Const.BRANDED_SHELL_PACKAGE_NAME;
        this.signatureConfig = shellConfig.getSignatureConfig();
        this.appSignSha256 = shellConfig.getAppSignSha256();
        this.riskCheckFlags = shellConfig.getRiskCheckFlags();
        this.configVersion = 2;
        this.keystoreLock = shellConfig.isKeystoreLock();
        this.authorizedSignSha256 = shellConfig.getAuthorizedSignSha256() == null
                ? new ArrayList<>() : new ArrayList<>(shellConfig.getAuthorizedSignSha256());
        ProtectionSettings fromFile = shellConfig.getProtectionSettings();
        this.protectionSettings = fromFile == null
                ? ProtectionSettings.forProfile(ProtectionSettings.ULTRA) : fromFile;
        // Destructive responses are prohibited regardless of any supplied config value.
        this.protectionSettings.setDestructiveResponsesEnabled(false);
    }

    public String getSlashShellPackageName() {
        return getShellPackageName().replaceAll("\\.", "/");
    }

    public String getAppComponentFactoryName() {
        return appComponentFactoryName;
    }

    public void setAppComponentFactoryName(String appComponentFactoryName) {
        this.appComponentFactoryName = appComponentFactoryName;
    }

    public String getApplicationName() {
        return applicationName;
    }

    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
    }

    public SignatureConfig getSignatureConfig() {
        return signatureConfig;
    }

    public void setSignatureConfig(SignatureConfig signatureConfig) {
        this.signatureConfig = signatureConfig;
    }

    public String getAppSignSha256() {
        return appSignSha256;
    }

    public void setAppSignSha256(String appSignSha256) {
        this.appSignSha256 = appSignSha256;
    }


    public String getDexSign() {
        return dexSign;
    }

    public void setDexSign(String dexSign) {
        this.dexSign = dexSign;
    }

    public int getInsnsXorKey() {
        return insnsXorKey;
    }

    public void setInsnsXorKey(int insnsXorKey) {
        this.insnsXorKey = insnsXorKey;
    }

    public int getRiskCheckFlags() {
        return riskCheckFlags;
    }

    public void setRiskCheckFlags(int riskCheckFlags) {
        this.riskCheckFlags = riskCheckFlags;
    }

    public int getConfigVersion() {
        return configVersion;
    }

    public ProtectionSettings getProtectionSettings() {
        return protectionSettings;
    }

    public void setProtectionSettings(ProtectionSettings protectionSettings) {
        this.protectionSettings = protectionSettings == null
                ? ProtectionSettings.forProfile(ProtectionSettings.ULTRA) : protectionSettings;
        this.protectionSettings.setDestructiveResponsesEnabled(false);
    }

    public boolean isKeystoreLock() {
        return keystoreLock;
    }

    public void setKeystoreLock(boolean keystoreLock) {
        this.keystoreLock = keystoreLock;
    }

    public List<String> getAuthorizedSignSha256() {
        return authorizedSignSha256;
    }

    public void setAuthorizedSignSha256(List<String> authorizedSignSha256) {
        this.authorizedSignSha256 = authorizedSignSha256 == null
                ? new ArrayList<>() : new ArrayList<>(authorizedSignSha256);
    }

    public String getJniSlashClassName() {
        return String.format(Locale.US, "%s/%s",
                getSlashShellPackageName(),
                Const.KEY_JNI_BASE_CLASS_NAME
        );
    }

    public String getJniClassNameSig() {
        return String.format(Locale.US, "L%s;", getJniSlashClassName());
    }

    public String toJson() {
        JSONObject jsonObject = new JSONObject();
        jsonObject.put("app_name", getApplicationName());
        jsonObject.put("acf_name", getAppComponentFactoryName());
        String jniClassName = getJniSlashClassName();
        jsonObject.put("jni_cls_name", jniClassName);
        if (!StringUtils.isBlank(getAppSignSha256())) {
            jsonObject.put("app_sign_sha256", getAppSignSha256());
        }
        jsonObject.put("dex_sign", getDexSign());
        jsonObject.put("insns_xor_key", getInsnsXorKey());
        jsonObject.put("risk_check_flags", getRiskCheckFlags());
        jsonObject.put("config_version", getConfigVersion());
        jsonObject.put("keystore_lock", isKeystoreLock());
        if (!authorizedSignSha256.isEmpty()) {
            jsonObject.put("authorized_sign_sha256", new org.json.JSONArray(authorizedSignSha256));
        }
        // Nested protection metadata. Native ignores unknown JSON fields; tooling
        // verifies the full authenticated envelope before trusting these switches.
        ProtectionSettings settings = getProtectionSettings();
        org.json.JSONObject protection = new org.json.JSONObject();
        protection.put("profile", settings.getProfile());
        protection.put("app_protection_enabled", settings.isAppProtectionEnabled());
        protection.put("dex_protection_enabled", settings.isDexProtectionEnabled());
        protection.put("native_vm_protection_enabled", settings.isNativeVmProtectionEnabled());
        protection.put("crypto_integrity_enabled", settings.isCryptoIntegrityEnabled());
        protection.put("payload_integrity_enabled", settings.isPayloadIntegrityEnabled());
        protection.put("native_hardening_enabled", settings.isNativeHardeningEnabled());
        protection.put("sensitive_data_protection_enabled", settings.isSensitiveDataProtectionEnabled());
        protection.put("secure_memory_enabled", settings.isSecureMemoryEnabled());
        protection.put("backend_integration_enabled", settings.isBackendIntegrationEnabled());
        protection.put("play_integrity_enabled", settings.isPlayIntegrityEnabled());
        protection.put("offline_operation_supported", settings.isOfflineOperationSupported());
        protection.put("destructive_responses_enabled", settings.isDestructiveResponsesEnabled());
        jsonObject.put("protection", protection);
        return jsonObject.toString();
    }

    public static ShellConfig getInstance() {
        return INSTANCE;
    }

    /** Diagnostic view only: never render signature credentials. */
    @Override
    public String toString() {
        return "ShellConfig{configVersion=" + configVersion
                + ", profile=" + (protectionSettings == null ? "?" : protectionSettings.getProfile())
                + ", keystoreLock=" + keystoreLock
                + ", signature=" + (signatureConfig == null ? "<none>" : signatureConfig.toString())
                + "}";
    }
}
