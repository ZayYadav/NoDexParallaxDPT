package com.parallax.parallax;

import com.parallax.parallax.builder.AndroidPackage;
import com.parallax.parallax.builder.Apk;
import com.parallax.parallax.config.Const;
import com.parallax.parallax.config.ProtectionSettings;
import com.parallax.parallax.config.ShellConfig;
import com.parallax.parallax.util.CryptoUtils;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Verifies the non-negotiable defaults and the two clearly separated lock modes. */
public class ProtectionConfigurationTest {

    @Test
    public void defaultProfileIsUltraWithNoKeystoreDependency() {
        ShellConfig config = ShellConfig.getInstance();
        ProtectionSettings settings = config.getProtectionSettings();
        Assert.assertEquals("ULTRA", settings.getProfile());
        Assert.assertTrue(settings.isAppProtectionEnabled());
        Assert.assertTrue(settings.isDexProtectionEnabled());
        Assert.assertTrue(settings.isNativeVmProtectionEnabled());
        Assert.assertTrue(settings.isCryptoIntegrityEnabled());
        Assert.assertTrue(settings.isPayloadIntegrityEnabled());
        Assert.assertTrue(settings.isNativeHardeningEnabled());
        Assert.assertTrue(settings.isSensitiveDataProtectionEnabled());
        Assert.assertTrue(settings.isSecureMemoryEnabled());
        Assert.assertTrue(settings.isOfflineOperationSupported());
        Assert.assertFalse(settings.isBackendIntegrationEnabled());
        Assert.assertFalse(settings.isPlayIntegrityEnabled());
        Assert.assertFalse(settings.isDestructiveResponsesEnabled());
        Assert.assertFalse(config.isKeystoreLock());
        Assert.assertTrue(config.getAuthorizedSignSha256().isEmpty());
    }

    @Test
    public void unknownProfileFailsClosedToUltra() {
        ProtectionSettings settings = ProtectionSettings.forProfile("not-a-profile");
        Assert.assertEquals("ULTRA", settings.getProfile());
        Assert.assertTrue(settings.isPayloadIntegrityEnabled());
        Assert.assertFalse(settings.isDestructiveResponsesEnabled());
    }

    @Test
    public void destructiveResponsesCannotBeEnabled() {
        ProtectionSettings settings = ProtectionSettings.forProfile("ULTRA");
        settings.setDestructiveResponsesEnabled(true);
        Assert.assertFalse(settings.isDestructiveResponsesEnabled());
        // A malicious config file must not be able to turn them on either.
        ShellConfig fromFile = ShellConfig.newInstance();
        fromFile.setProtectionSettings(settings);
        Assert.assertFalse(fromFile.getProtectionSettings().isDestructiveResponsesEnabled());
    }

    @Test
    public void builderDefaultsToUnlockedMode() {
        AndroidPackage.Builder builder = new AndroidPackage.Builder() {
            @Override
            public AndroidPackage build() {
                return null;
            }
        };
        Assert.assertFalse(builder.keystoreLock);
        Assert.assertNull(builder.keystorePath);
    }

    @Test
    public void configFileLockIsNotSilentlyDowngraded() {
        ShellConfig config = ShellConfig.newInstance();
        config.setKeystoreLock(true);

        AndroidPackage packageWithoutCliOverride = new Apk.Builder().build();
        Assert.assertTrue(packageWithoutCliOverride.effectiveKeystoreLock(config));

        AndroidPackage explicitOff = new Apk.Builder().keystoreLock(false).build();
        Assert.assertFalse(explicitOff.effectiveKeystoreLock(config));
    }

    @Test
    public void keystoreLockArgumentIsStrict() {
        Assert.assertTrue(Parallax.parseBooleanOption("true", false, Const.OPTION_KEYSTORE_LOCK_LONG));
        Assert.assertFalse(Parallax.parseBooleanOption("false", true, Const.OPTION_KEYSTORE_LOCK_LONG));
        Assert.assertFalse(Parallax.parseBooleanOption(null, false, Const.OPTION_KEYSTORE_LOCK_LONG));
        try {
            Parallax.parseBooleanOption("maybe", false, Const.OPTION_KEYSTORE_LOCK_LONG);
            Assert.fail("invalid lock value must be rejected, not downgraded");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
    }

    @Test
    public void signatureConfigNeverRendersPasswords() {
        ShellConfig.SignatureConfig signature = new ShellConfig.SignatureConfig();
        signature.setKeystore("/secret/prod.jks");
        signature.setAlias("release");
        signature.setStorePassword("super-secret-store");
        signature.setKeyPassword("super-secret-key");
        String rendered = signature.toString();
        Assert.assertFalse(rendered.contains("super-secret-store"));
        Assert.assertFalse(rendered.contains("super-secret-key"));
        Assert.assertTrue(rendered.contains("<redacted>"));

        ShellConfig config = ShellConfig.newInstance();
        config.setSignatureConfig(signature);
        Assert.assertFalse(config.toString().contains("super-secret-store"));
    }

    @Test
    public void hkdfProducesDomainSeparatedKeys() {
        byte[] ikm = new byte[32];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] a = CryptoUtils.hkdfSha256(ikm, null, "label-a".getBytes(StandardCharsets.US_ASCII), 32);
        byte[] b = CryptoUtils.hkdfSha256(ikm, null, "label-b".getBytes(StandardCharsets.US_ASCII), 32);
        byte[] aAgain = CryptoUtils.hkdfSha256(ikm, null, "label-a".getBytes(StandardCharsets.US_ASCII), 32);
        Assert.assertArrayEquals(a, aAgain);
        Assert.assertFalse(Arrays.equals(a, b));
        Assert.assertEquals(32, a.length);
    }
}
