package com.parallax.parallax.util;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptographic primitives for the protection processor.
 *
 * <p>Two authenticated configuration envelope versions are supported:</p>
 * <ul>
 *   <li>{@code PAR1} (legacy): AES-256-CBC with an Encrypt-then-MAC HMAC-SHA256 tag and a
 *       deterministic IV. Kept for decryption only so previously protected artifacts remain
 *       readable. New writes never use it.</li>
 *   <li>{@code PAR2} (default): AES-256-GCM with a fresh 96-bit CSPRNG nonce per payload and
 *       an HKDF-SHA256 domain-separated key. The magic, nonce and a fixed domain label are
 *       authenticated as AAD, so header swapping and cross-purpose key reuse are rejected.</li>
 * </ul>
 *
 * <p>Keys embedded in a client are observable by a device owner. These constructions protect
 * artifact integrity against casual modification; they are not a secret-storage mechanism.</p>
 */
public final class CryptoUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final byte[] CONFIG_MAGIC_V1 = {'P', 'A', 'R', '1'};
    private static final byte[] CONFIG_MAGIC_V2 = {'P', 'A', 'R', '2'};
    private static final int V1_TAG_BITS = 256;
    private static final int V1_TAG_BYTES = V1_TAG_BITS / 8;
    private static final int V1_IV_BYTES = 16;
    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BYTES = 16;
    private static final int GCM_TAG_BITS = GCM_TAG_BYTES * 8;
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final String V1_ENC_LABEL = "Parallax/config/encryption/v1";
    private static final String V1_MAC_LABEL = "Parallax/config/authentication/v1";
    private static final String V2_KEY_LABEL = "Parallax/config/v2/encryption";
    private static final String V2_AAD_LABEL = "Parallax/config/v2/aad";

    public static final String RC4Transform = "RC4";

    private CryptoUtils() {
    }

    public static byte[] rc4Crypt(byte[] key, byte[] in) {
        try {
            Cipher cipher = Cipher.getInstance(RC4Transform);
            SecretKeySpec spec = new SecretKeySpec(key, RC4Transform);
            cipher.init(Cipher.ENCRYPT_MODE, spec);
            return cipher.doFinal(in);
        } catch (Exception e) {
            // Callers treat null as a hard failure and abort protection.
            return null;
        }
    }

    /** HMAC-SHA256 with a String message, retained for derived-key compatibility. */
    public static byte[] hmacSha256(byte[] key, String keyMaterial) {
        if (key == null || key.length == 0 || keyMaterial == null || keyMaterial.isEmpty()) {
            throw new IllegalArgumentException("invalid hmac input");
        }
        return hmacSha256(key, keyMaterial.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] hmacSha256(byte[] key, byte[] input) {
        if (key == null || key.length == 0 || input == null || input.length == 0) {
            throw new IllegalArgumentException("invalid hmac input");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(key, HMAC_SHA256));
            return mac.doFinal(input);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("hmac-sha256 failed", e);
        }
    }

    /**
     * HKDF-SHA256 (RFC 5869) extract-and-expand with domain-separated info.
     * Used to derive independent keys from one build-bound master secret.
     */
    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outputLength) {
        if (ikm == null || ikm.length == 0) {
            throw new IllegalArgumentException("hkdf ikm is empty");
        }
        if (outputLength <= 0 || outputLength > 255 * 32) {
            throw new IllegalArgumentException("invalid hkdf output length");
        }
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] prk = hmacSha256(effectiveSalt, ikm);
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(prk, HMAC_SHA256));
            byte[] output = new byte[outputLength];
            byte[] block = new byte[0];
            int written = 0;
            byte counter = 1;
            while (written < outputLength) {
                mac.update(block);
                mac.update(info == null ? new byte[0] : info);
                mac.update(counter);
                block = mac.doFinal();
                int take = Math.min(block.length, outputLength - written);
                System.arraycopy(block, 0, output, written, take);
                written += take;
                counter++;
            }
            java.util.Arrays.fill(prk, (byte) 0);
            java.util.Arrays.fill(block, (byte) 0);
            return output;
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("hkdf-sha256 failed", e);
        }
    }

    public static boolean constantTimeEquals(byte[] left, byte[] right) {
        if (left == null || right == null || left.length != right.length) {
            return false;
        }
        int difference = 0;
        for (int i = 0; i < left.length; i++) {
            difference |= left[i] ^ right[i];
        }
        return difference == 0;
    }

    public static void secureWipe(byte[] data) {
        if (data != null) {
            java.util.Arrays.fill(data, (byte) 0);
        }
    }

    /** Legacy AES-CBC encryption. Retained for old tooling; no longer used for config writes. */
    public static byte[] aesEncrypt(byte[] key, byte[] iv, byte[] in) {
        try {
            Key secretKeySpec = new SecretKeySpec(key, "AES");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            IvParameterSpec ivParameterSpec = new IvParameterSpec(iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, ivParameterSpec);
            return cipher.doFinal(in);
        } catch (Exception e) {
            return null;
        }
    }

    /** AES-CBC decryption used only by the legacy PAR1 envelope reader. */
    public static byte[] aesCbcDecrypt(byte[] key, byte[] iv, byte[] ciphertext) {
        if (key == null || iv == null || iv.length != V1_IV_BYTES
                || ciphertext == null || ciphertext.length == 0 || (ciphertext.length % 16) != 0) {
            throw new IllegalArgumentException("invalid AES-CBC input");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(ciphertext);
        } catch (Exception e) {
            throw new IllegalStateException("AES-CBC decryption failed", e);
        }
    }

    /**
     * AES-256-GCM authenticated encryption. Output is {@code ciphertext || 16-byte tag}.
     * Callers persist the nonce in their versioned envelope and authenticate it as AAD.
     */
    public static byte[] aesGcmEncrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("AES-GCM requires a 256-bit key");
        }
        if (nonce == null || nonce.length != GCM_NONCE_BYTES) {
            throw new IllegalArgumentException("AES-GCM requires a 96-bit nonce");
        }
        if (plaintext == null) {
            throw new IllegalArgumentException("plaintext is null");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (aad != null && aad.length != 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    /** AES-256-GCM authenticated decryption; throws on any tag mismatch. */
    public static byte[] aesGcmDecrypt(byte[] key, byte[] nonce, byte[] aad, byte[] sealed) {
        if (key == null || key.length != 32 || nonce == null || nonce.length != GCM_NONCE_BYTES
                || sealed == null || sealed.length <= GCM_TAG_BYTES) {
            throw new IllegalArgumentException("invalid AES-GCM input");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (aad != null && aad.length != 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(sealed);
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM authentication failed", e);
        }
    }

    /** Fresh 96-bit nonce from the JVM CSPRNG (shared by GCM and ChaCha20-Poly1305). */
    public static byte[] generateNonce() {
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        SECURE_RANDOM.nextBytes(nonce);
        return nonce;
    }

    /** Standard ChaCha20-Poly1305 AEAD. Output is ciphertext || 16-byte tag. */
    public static byte[] chacha20Poly1305Encrypt(byte[] key, byte[] nonce, byte[] aad,
                                                 byte[] plaintext) {
        return chacha20Poly1305(Cipher.ENCRYPT_MODE, key, nonce, aad, plaintext);
    }

    public static byte[] chacha20Poly1305Decrypt(byte[] key, byte[] nonce, byte[] aad,
                                                 byte[] sealed) {
        return chacha20Poly1305(Cipher.DECRYPT_MODE, key, nonce, aad, sealed);
    }

    private static byte[] chacha20Poly1305(int mode, byte[] key, byte[] nonce, byte[] aad,
                                           byte[] input) {
        if (key == null || key.length != 32 || nonce == null || nonce.length != GCM_NONCE_BYTES
                || input == null) {
            throw new IllegalArgumentException("invalid ChaCha20-Poly1305 input");
        }
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            // JDK's ChaCha20-Poly1305 takes a 96-bit IvParameterSpec (tag is fixed at 128 bits).
            cipher.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            if (aad != null && aad.length != 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(input);
        } catch (Exception e) {
            throw new IllegalStateException("ChaCha20-Poly1305 operation failed", e);
        }
    }

    /** SHA-256 digest used by integrity manifests. */
    public static byte[] sha256(byte[] input) {
        if (input == null) {
            throw new IllegalArgumentException("sha256 input is null");
        }
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Ed25519 key pair for signing authenticated metadata and integrity manifests. */
    public static KeyPair generateEd25519KeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Ed25519 unavailable", e);
        }
    }

    private static final int SIGN_MODE = 1;
    private static final int VERIFY_MODE = 2;

    public static byte[] ed25519Sign(PrivateKey privateKey, byte[] data) {
        return ed25519(SIGN_MODE, privateKey, data, null);
    }

    public static boolean ed25519Verify(PublicKey publicKey, byte[] data, byte[] signature) {
        try {
            return ed25519(VERIFY_MODE, publicKey, data, signature) != null;
        } catch (IllegalStateException invalid) {
            return false;
        }
    }

    private static byte[] ed25519(int mode, Key key, byte[] data, byte[] signature) {
        if (key == null || data == null) {
            throw new IllegalArgumentException("invalid Ed25519 input");
        }
        try {
            Signature signer = Signature.getInstance("Ed25519");
            if (mode == SIGN_MODE) {
                signer.initSign((PrivateKey) key);
                signer.update(data);
                return signer.sign();
            }
            if (signature == null) {
                throw new IllegalArgumentException("signature is null");
            }
            signer.initVerify((PublicKey) key);
            signer.update(data);
            return signer.verify(signature) ? new byte[0] : null;
        } catch (Exception e) {
            throw new IllegalStateException("Ed25519 operation failed", e);
        }
    }

    /**
     * Write a PAR2 authenticated configuration envelope.
     * Layout: {@code "PAR2" || nonce[12] || AES-256-GCM(ciphertext||tag)}.
     */
    public static byte[] encryptAuthenticatedConfig(byte[] masterKey, byte[] plaintext) {
        return encryptAuthenticatedConfig(masterKey, null, plaintext);
    }

    /**
     * Backward-compatible overload. The {@code iv} argument is ignored by PAR2 writes;
     * callers that still pass a deterministic legacy IV are migrated automatically.
     */
    public static byte[] encryptAuthenticatedConfig(byte[] masterKey, byte[] iv, byte[] plaintext) {
        if (masterKey == null || masterKey.length == 0 || plaintext == null) {
            throw new IllegalArgumentException("invalid config input");
        }
        byte[] key = hkdfSha256(masterKey, null, V2_KEY_LABEL.getBytes(StandardCharsets.US_ASCII), 32);
        byte[] nonce = generateNonce();
        byte[] aad = buildV2Aad(nonce);
        try {
            byte[] sealed = aesGcmEncrypt(key, nonce, aad, plaintext);
            byte[] envelope = new byte[CONFIG_MAGIC_V2.length + nonce.length + sealed.length];
            System.arraycopy(CONFIG_MAGIC_V2, 0, envelope, 0, CONFIG_MAGIC_V2.length);
            System.arraycopy(nonce, 0, envelope, CONFIG_MAGIC_V2.length, nonce.length);
            System.arraycopy(sealed, 0, envelope, CONFIG_MAGIC_V2.length + nonce.length, sealed.length);
            return envelope;
        } finally {
            secureWipe(key);
            secureWipe(aad);
        }
    }

    /**
     * Read an authenticated envelope. PAR2 is preferred; PAR1 is accepted for legacy
     * artifacts after a constant-time HMAC verification and strict PKCS#7 validation.
     * Malformed or unauthenticated data is rejected before any plaintext is returned.
     */
    public static byte[] decryptAuthenticatedConfig(byte[] envelope, byte[] masterKey) {
        return decryptAuthenticatedConfig(envelope, masterKey, null);
    }

    /**
     * Same as above, with the build-bound root key supplied for legacy PAR1 IV recovery.
     * The native loader always has that root key; tooling can pass it when reading old
     * artifacts. PAR2 ignores {@code rootKey}.
     */
    public static byte[] decryptAuthenticatedConfig(byte[] envelope, byte[] masterKey, byte[] rootKey) {
        if (envelope == null || envelope.length < CONFIG_MAGIC_V2.length + GCM_NONCE_BYTES + GCM_TAG_BYTES) {
            throw new IllegalArgumentException("configuration envelope is truncated");
        }
        if (masterKey == null || masterKey.length == 0) {
            throw new IllegalArgumentException("configuration master key is empty");
        }
        byte[] magic = java.util.Arrays.copyOf(envelope, CONFIG_MAGIC_V2.length);
        if (constantTimeEquals(magic, CONFIG_MAGIC_V2)) {
            byte[] nonce = java.util.Arrays.copyOfRange(envelope, 4, 4 + GCM_NONCE_BYTES);
            byte[] sealed = java.util.Arrays.copyOfRange(envelope, 4 + GCM_NONCE_BYTES, envelope.length);
            byte[] key = hkdfSha256(masterKey, null, V2_KEY_LABEL.getBytes(StandardCharsets.US_ASCII), 32);
            byte[] aad = buildV2Aad(nonce);
            try {
                return aesGcmDecrypt(key, nonce, aad, sealed);
            } finally {
                secureWipe(key);
                secureWipe(aad);
                secureWipe(nonce);
            }
        }
        if (constantTimeEquals(magic, CONFIG_MAGIC_V1)) {
            return decryptLegacyConfig(envelope, masterKey, rootKey);
        }
        throw new IllegalArgumentException("unknown configuration envelope version");
    }

    private static byte[] buildV2Aad(byte[] nonce) {
        byte[] label = V2_AAD_LABEL.getBytes(StandardCharsets.US_ASCII);
        byte[] aad = new byte[CONFIG_MAGIC_V2.length + nonce.length + label.length];
        System.arraycopy(CONFIG_MAGIC_V2, 0, aad, 0, CONFIG_MAGIC_V2.length);
        System.arraycopy(nonce, 0, aad, CONFIG_MAGIC_V2.length, nonce.length);
        System.arraycopy(label, 0, aad, CONFIG_MAGIC_V2.length + nonce.length, label.length);
        return aad;
    }

    private static byte[] decryptLegacyConfig(byte[] envelope, byte[] masterKey, byte[] rootKey) {
        if (envelope.length < CONFIG_MAGIC_V1.length + V1_TAG_BYTES + 16) {
            throw new IllegalArgumentException("legacy configuration envelope is truncated");
        }
        int authenticatedLength = envelope.length - V1_TAG_BYTES;
        byte[] expectedTag = null;
        byte[] actualTag = null;
        byte[] encKey = null;
        byte[] macKey = null;
        byte[] iv = null;
        byte[] plaintext = null;
        try {
            expectedTag = java.util.Arrays.copyOfRange(envelope, authenticatedLength, envelope.length);
            encKey = hmacSha256(masterKey, V1_ENC_LABEL);
            macKey = hmacSha256(masterKey, V1_MAC_LABEL);
            actualTag = hmacSha256(macKey, java.util.Arrays.copyOf(envelope, authenticatedLength));
            if (!constantTimeEquals(expectedTag, actualTag)) {
                throw new IllegalStateException("configuration authentication failed");
            }
            // The legacy IV was a fixed tweak of the 16-byte build/root key, never random.
            byte[] ivSource = rootKey == null ? masterKey : rootKey;
            if (ivSource.length < V1_IV_BYTES) {
                throw new IllegalArgumentException("legacy root key is too short");
            }
            iv = java.util.Arrays.copyOf(ivSource, V1_IV_BYTES);
            iv[3] = 0x2f;
            iv[9] = 0x76;
            byte[] ciphertext = java.util.Arrays.copyOfRange(envelope, CONFIG_MAGIC_V1.length, authenticatedLength);
            plaintext = aesCbcDecrypt(encKey, iv, ciphertext);
            return plaintext;
        } finally {
            secureWipe(expectedTag);
            secureWipe(actualTag);
            secureWipe(encKey);
            secureWipe(macKey);
            secureWipe(iv);
        }
    }
}
