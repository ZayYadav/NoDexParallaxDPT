package com.parallax.parallax;

import com.parallax.parallax.util.KeystoreUtils;

import org.junit.Assert;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Exercises both signature modes with the repository's test-only debug keystore. */
public class KeystoreLockModeTest {

    private static Path repositoryRoot() {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        while (current != null && !Files.isRegularFile(current.resolve("settings.gradle"))) {
            current = current.getParent();
        }
        if (current == null) {
            throw new AssertionError("cannot locate repository root");
        }
        return current;
    }

    @Test
    public void explicitLockKeystoreProducesCertificateDigest() {
        String keystore = repositoryRoot().resolve("parallax/src/main/assets/parallax.jks").toString();
        String digest = KeystoreUtils.certificateSha256(keystore, "key0", "android".toCharArray());
        Assert.assertNotNull(digest);
        Assert.assertEquals(64, digest.length());
        Assert.assertTrue(digest.matches("[0-9a-f]{64}"));
    }

    @Test
    public void lockFailsClosedOnBadAliasPasswordOrPath() {
        String keystore = repositoryRoot().resolve("parallax/src/main/assets/parallax.jks").toString();
        Assert.assertNull(KeystoreUtils.certificateSha256(keystore, "missing-alias", "android".toCharArray()));
        Assert.assertNull(KeystoreUtils.certificateSha256(keystore, "key0", "wrong-password".toCharArray()));
        Assert.assertNull(KeystoreUtils.certificateSha256("/nonexistent/release.jks", "key0", "android".toCharArray()));
        Assert.assertNull(KeystoreUtils.certificateSha256(keystore, "key0", null));
    }
}
