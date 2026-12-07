package com.parallax.parallax.config;

import java.util.Locale;

/**
 * Default-on protection switches and documented security profiles.
 *
 * <p>The profile is build-time metadata carried inside the authenticated protection
 * configuration. It is intentionally independent of optional Keystore.jks locking: every
 * profile works with signature locking off (the default) and with it explicitly enabled.</p>
 */
public final class ProtectionSettings {

    public static final String STANDARD = "STANDARD";
    public static final String ADVANCED = "ADVANCED";
    public static final String ULTRA = "ULTRA";

    private String profile = ULTRA;
    private boolean appProtectionEnabled = true;
    private boolean dexProtectionEnabled = true;
    private boolean nativeVmProtectionEnabled = true;
    private boolean cryptoIntegrityEnabled = true;
    private boolean payloadIntegrityEnabled = true;
    private boolean nativeHardeningEnabled = true;
    private boolean sensitiveDataProtectionEnabled = true;
    private boolean secureMemoryEnabled = true;
    private boolean backendIntegrationEnabled = false;
    private boolean playIntegrityEnabled = false;
    private boolean offlineOperationSupported = true;
    private boolean destructiveResponsesEnabled = false;

    public ProtectionSettings() {
    }

    /** Apply a named profile. Unknown names fail closed to ULTRA. */
    public static ProtectionSettings forProfile(String name) {
        ProtectionSettings settings = new ProtectionSettings();
        String normalized = name == null ? "" : name.trim().toUpperCase(Locale.US);
        if (STANDARD.equals(normalized)) {
            settings.profile = STANDARD;
            // Standard keeps payload authentication and DEX/VM protection intact but
            // records the lower strictness tier for tooling and diagnostics.
            settings.nativeHardeningEnabled = true;
        } else if (ADVANCED.equals(normalized)) {
            settings.profile = ADVANCED;
        } else {
            settings.profile = ULTRA;
        }
        // Non-negotiable invariants: these are never profile-disabled.
        settings.appProtectionEnabled = true;
        settings.dexProtectionEnabled = true;
        settings.nativeVmProtectionEnabled = true;
        settings.cryptoIntegrityEnabled = true;
        settings.payloadIntegrityEnabled = true;
        settings.sensitiveDataProtectionEnabled = true;
        settings.secureMemoryEnabled = true;
        settings.offlineOperationSupported = true;
        // Destructive responses are prohibited in every profile.
        settings.destructiveResponsesEnabled = false;
        return settings;
    }

    public String getProfile() {
        return profile;
    }

    public void setProfile(String profile) {
        this.profile = forProfile(profile).profile;
    }

    public boolean isAppProtectionEnabled() {
        return appProtectionEnabled;
    }

    public boolean isDexProtectionEnabled() {
        return dexProtectionEnabled;
    }

    public boolean isNativeVmProtectionEnabled() {
        return nativeVmProtectionEnabled;
    }

    public boolean isCryptoIntegrityEnabled() {
        return cryptoIntegrityEnabled;
    }

    public boolean isPayloadIntegrityEnabled() {
        return payloadIntegrityEnabled;
    }

    public boolean isNativeHardeningEnabled() {
        return nativeHardeningEnabled;
    }

    public boolean isSensitiveDataProtectionEnabled() {
        return sensitiveDataProtectionEnabled;
    }

    public boolean isSecureMemoryEnabled() {
        return secureMemoryEnabled;
    }

    public boolean isBackendIntegrationEnabled() {
        return backendIntegrationEnabled;
    }

    public boolean isPlayIntegrityEnabled() {
        return playIntegrityEnabled;
    }

    public boolean isOfflineOperationSupported() {
        return offlineOperationSupported;
    }

    public boolean isDestructiveResponsesEnabled() {
        return destructiveResponsesEnabled;
    }

    /** Destructive responses stay off; supplied values are ignored. */
    public void setDestructiveResponsesEnabled(boolean ignored) {
        this.destructiveResponsesEnabled = false;
    }

    /** Backend and Play Integrity remain off unless a trusted deployment enables them. */
    public void setBackendIntegrationEnabled(boolean enabled) {
        this.backendIntegrationEnabled = enabled;
    }

    public void setPlayIntegrityEnabled(boolean enabled) {
        this.playIntegrityEnabled = enabled;
    }
}
