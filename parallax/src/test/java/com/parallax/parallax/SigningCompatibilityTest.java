package com.parallax.parallax;

import com.parallax.parallax.config.ShellConfig;

import org.junit.Assert;
import org.junit.Test;

public class SigningCompatibilityTest {

    @Test
    public void defaultConfigDoesNotPinAnyCertificate() {
        ShellConfig config = ShellConfig.getInstance();
        String previousPin = config.getAppSignSha256();
        String previousPackage = config.getShellPackageName();
        try {
            config.setShellPackageName("com.parallax.shell");
            config.setAppSignSha256(null);

            Assert.assertFalse("no pin means any signing certificate is accepted",
                    config.toJson().contains("app_sign_sha256"));
        } finally {
            config.setAppSignSha256(previousPin);
            config.setShellPackageName(previousPackage);
        }
    }

    @Test
    public void explicitPinIsSerializedForRuntimeVerification() {
        ShellConfig config = ShellConfig.getInstance();
        String previousPin = config.getAppSignSha256();
        String previousPackage = config.getShellPackageName();
        String pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        try {
            config.setShellPackageName("com.parallax.shell");
            config.setAppSignSha256(pin);

            Assert.assertTrue(config.toJson().contains("\"app_sign_sha256\":\"" + pin + "\""));
        } finally {
            config.setAppSignSha256(previousPin);
            config.setShellPackageName(previousPackage);
        }
    }
}
