package com.parallax.parallax;

import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.IntegrityManifest;

import org.json.JSONObject;
import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;

/** Standard-library AEAD, signature and integrity-manifest verification. */
public class ModernCryptoTest {

    @Test
    public void chaCha20Poly1305RoundTripAndTamperRejection() {
        byte[] key = new byte[32];
        byte[] nonce = CryptoUtils.generateNonce();
        Arrays.fill(key, (byte) 0x5a);
        byte[] aad = "Parallax/test/chacha/v1".getBytes(StandardCharsets.US_ASCII);
        byte[] plaintext = "protected metadata".getBytes(StandardCharsets.UTF_8);

        byte[] sealed = CryptoUtils.chacha20Poly1305Encrypt(key, nonce, aad, plaintext);
        Assert.assertEquals(plaintext.length + 16, sealed.length);
        Assert.assertArrayEquals(plaintext, CryptoUtils.chacha20Poly1305Decrypt(key, nonce, aad, sealed));

        byte[] tampered = sealed.clone();
        tampered[0] ^= 1;
        try {
            CryptoUtils.chacha20Poly1305Decrypt(key, nonce, aad, tampered);
            Assert.fail("tampered AEAD payload must not authenticate");
        } catch (IllegalStateException expected) {
            // required behavior
        }
    }

    @Test
    public void noncesAreUnique() {
        Assert.assertFalse(Arrays.equals(CryptoUtils.generateNonce(), CryptoUtils.generateNonce()));
    }

    @Test
    public void ed25519SignVerifyAndRejectModifiedData() {
        KeyPair pair = CryptoUtils.generateEd25519KeyPair();
        byte[] data = "release-manifest".getBytes(StandardCharsets.UTF_8);
        byte[] signature = CryptoUtils.ed25519Sign(pair.getPrivate(), data);

        Assert.assertTrue(CryptoUtils.ed25519Verify(pair.getPublic(), data, signature));
        Assert.assertFalse(CryptoUtils.ed25519Verify(pair.getPublic(),
                "different".getBytes(StandardCharsets.UTF_8), signature));

        KeyPair other = CryptoUtils.generateEd25519KeyPair();
        Assert.assertFalse(CryptoUtils.ed25519Verify(other.getPublic(), data, signature));
    }

    @Test
    public void signedIntegrityManifestDetectsContentChangeAndSignatureChange() {
        KeyPair pair = IntegrityManifest.ephemeralSigningKey();
        IntegrityManifest manifest = new IntegrityManifest();
        manifest.add("shell.dex", new byte[] {1, 2, 3});
        manifest.add("libcparallax.so", new byte[] {4, 5, 6});

        JSONObject signed = manifest.sign(pair.getPrivate());
        IntegrityManifest verified = IntegrityManifest.verify(signed, pair.getPublic());
        Assert.assertEquals(2, verified.entries().size());
        Assert.assertEquals(manifest.entries(), verified.entries());

        JSONObject tampered = new JSONObject(signed.toString());
        JSONObject entries = new JSONObject(tampered.getJSONObject("entries").toString());
        entries.put("shell.dex", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        tampered.put("entries", entries);
        try {
            IntegrityManifest.verify(tampered, pair.getPublic());
            Assert.fail("modified manifest must not verify");
        } catch (IllegalStateException expected) {
            // required behavior
        }
    }

    @Test
    public void manifestRejectsMissingSignature() {
        KeyPair pair = IntegrityManifest.ephemeralSigningKey();
        IntegrityManifest manifest = new IntegrityManifest();
        manifest.add("a", new byte[] {1});
        JSONObject signed = manifest.sign(pair.getPrivate());
        signed.remove("signature");
        try {
            IntegrityManifest.verify(signed, pair.getPublic());
            Assert.fail("unsigned manifest must be rejected");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
    }
}
