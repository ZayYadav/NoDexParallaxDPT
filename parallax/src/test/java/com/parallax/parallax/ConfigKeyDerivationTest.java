package com.parallax.parallax;

import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.KeyUtils;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class ConfigKeyDerivationTest {

    @Test
    public void testHmacSha256Rfc4231() {
        byte[] key = new byte[20];
        Arrays.fill(key, (byte) 0x0b);
        byte[] expected = hexToBytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        Assert.assertArrayEquals(expected, CryptoUtils.hmacSha256(key, "Hi There"));
    }

    @Test
    public void testDeriveAes256KeyAndLegacyIv() {
        byte[] randomKey = new byte[16];
        for (int i = 0; i < randomKey.length; i++) {
            randomKey[i] = (byte) (0x10 + i);
        }
        randomKey[3] = 0x20;
        randomKey[9] = 0x74;

        String keyMaterial = "com.example.app" + "_" + "a1b2c3d4e5f67890";
        Assert.assertEquals(32, CryptoUtils.hmacSha256(randomKey, keyMaterial).length);

        byte[] iv = KeyUtils.generateIV(randomKey);
        Assert.assertEquals(16, iv.length);
        Assert.assertEquals((byte) 0x2f, iv[3]);
        Assert.assertEquals((byte) 0x76, iv[9]);
    }

    @Test
    public void testPar2EnvelopeRoundTripAndRandomNonce() {
        byte[] masterKey = new byte[32];
        Arrays.fill(masterKey, (byte) 0x37);
        byte[] plaintext = "{\"app_name\":\"com.example.App\"}".getBytes(StandardCharsets.UTF_8);

        byte[] first = CryptoUtils.encryptAuthenticatedConfig(masterKey, plaintext);
        byte[] second = CryptoUtils.encryptAuthenticatedConfig(masterKey, plaintext);

        Assert.assertArrayEquals(new byte[] {'P', 'A', 'R', '2'}, Arrays.copyOf(first, 4));
        // 4 magic + 12 nonce + plaintext + 16 GCM tag
        Assert.assertEquals(4 + 12 + plaintext.length + 16, first.length);
        Assert.assertFalse(Arrays.equals(first, second)); // fresh nonce per write
        Assert.assertArrayEquals(plaintext, CryptoUtils.decryptAuthenticatedConfig(first, masterKey));
        Assert.assertArrayEquals(plaintext, CryptoUtils.decryptAuthenticatedConfig(second, masterKey));
    }

    @Test
    public void testPar2RejectsTamperedHeaderCiphertextAndWrongKey() {
        byte[] masterKey = new byte[32];
        Arrays.fill(masterKey, (byte) 0x51);
        byte[] envelope = CryptoUtils.encryptAuthenticatedConfig(masterKey,
                "secret".getBytes(StandardCharsets.UTF_8));

        byte[] wrongMagic = envelope.clone();
        wrongMagic[3] = 'X';
        assertRejected(wrongMagic, masterKey);

        byte[] tamperedNonce = envelope.clone();
        tamperedNonce[4] ^= 0x01;
        assertRejected(tamperedNonce, masterKey);

        byte[] tamperedTag = envelope.clone();
        tamperedTag[tamperedTag.length - 1] ^= 0x01;
        assertRejected(tamperedTag, masterKey);

        byte[] wrongKey = new byte[32];
        Arrays.fill(wrongKey, (byte) 0x52);
        assertRejected(envelope, wrongKey);
    }

    @Test
    public void testLegacyPar1StillDecryptsAfterMigration() {
        byte[] rootKey = new byte[16];
        Arrays.fill(rootKey, (byte) 0x63);
        byte[] masterKey = CryptoUtils.hmacSha256(rootKey, "com.example.app_build");
        byte[] plaintext = "legacy".getBytes(StandardCharsets.UTF_8);
        byte[] legacy = buildLegacyEnvelope(masterKey, rootKey, plaintext);

        Assert.assertArrayEquals(new byte[] {'P', 'A', 'R', '1'}, Arrays.copyOf(legacy, 4));
        Assert.assertArrayEquals(plaintext,
                CryptoUtils.decryptAuthenticatedConfig(legacy, masterKey, rootKey));
    }

    @Test(expected = IllegalArgumentException.class)
    public void testHmacRejectEmptyKeyMaterial() {
        CryptoUtils.hmacSha256(new byte[16], "");
    }

    @Test
    public void testGetBuildKeyWithoutJarManifest() {
        String buildKey = Parallax.getBuildKey();
        Assert.assertTrue(buildKey == null || !buildKey.isEmpty());
    }

    private static void assertRejected(byte[] envelope, byte[] key) {
        try {
            CryptoUtils.decryptAuthenticatedConfig(envelope, key);
            Assert.fail("tampered/unauthenticated config must be rejected");
        } catch (IllegalArgumentException | IllegalStateException expected) {
            // required behavior
        }
    }

    /** Reproduces the PAR1 envelope so migration compatibility is actually tested. */
    private static byte[] buildLegacyEnvelope(byte[] masterKey, byte[] rootKey, byte[] plaintext) {
        byte[] encKey = CryptoUtils.hmacSha256(masterKey, "Parallax/config/encryption/v1");
        byte[] macKey = CryptoUtils.hmacSha256(masterKey, "Parallax/config/authentication/v1");
        byte[] iv = Arrays.copyOf(rootKey, 16);
        iv[3] = 0x2f;
        iv[9] = 0x76;
        byte[] ciphertext = CryptoUtils.aesEncrypt(encKey, iv, plaintext);
        byte[] headerAndCiphertext = new byte[4 + ciphertext.length];
        System.arraycopy(new byte[] {'P', 'A', 'R', '1'}, 0, headerAndCiphertext, 0, 4);
        System.arraycopy(ciphertext, 0, headerAndCiphertext, 4, ciphertext.length);
        byte[] tag = CryptoUtils.hmacSha256(macKey, headerAndCiphertext);
        byte[] envelope = Arrays.copyOf(headerAndCiphertext, headerAndCiphertext.length + tag.length);
        System.arraycopy(tag, 0, envelope, headerAndCiphertext.length, tag.length);
        return envelope;
    }

    private static byte[] hexToBytes(String hex) {
        byte[] data = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }
}
