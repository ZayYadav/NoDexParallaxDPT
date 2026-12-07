package com.parallax.parallax.util;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.Locale;

/**
 * Certificate digest extraction for the optional keystore lock.
 *
 * <p>Only explicitly supplied keystores are read. Passwords are char arrays so callers
 * can clear them; nothing here writes credentials into protected applications or logs.</p>
 */
public final class KeystoreUtils {

    private KeystoreUtils() {
    }

    public static KeyStore load(InputStream inputStream, char[] password) {
        if (inputStream == null || password == null) {
            return null;
        }
        byte[] data;
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = inputStream.read(buffer)) != -1) {
                output.write(buffer, 0, read);
            }
            data = output.toByteArray();
        } catch (IOException e) {
            return null;
        }
        try {
            for (String type : new String[] {"JKS", "PKCS12", "BKS"}) {
                try {
                    KeyStore keystore = KeyStore.getInstance(type);
                    keystore.load(new ByteArrayInputStream(data), password);
                    return keystore;
                } catch (Exception ignored) {
                    // try next supported format
                }
            }
            return null;
        } finally {
            java.util.Arrays.fill(data, (byte) 0);
        }
    }

    /** Lowercase hex SHA-256 of the certificate, or null when the input is invalid. */
    public static String certificateSha256(String keystorePath, String alias, char[] password) {
        if (keystorePath == null || keystorePath.isEmpty() || alias == null || alias.isEmpty()
                || password == null) {
            return null;
        }
        File file = new File(keystorePath);
        if (!file.isFile()) {
            return null;
        }
        try (InputStream in = new FileInputStream(file)) {
            KeyStore keystore = load(in, password);
            if (keystore == null) {
                return null;
            }
            Certificate certificate = keystore.getCertificate(alias);
            if (certificate == null) {
                return null;
            }
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
            StringBuilder hex = new StringBuilder(64);
            for (byte value : digest) {
                hex.append(String.format(Locale.US, "%02x", value));
            }
            java.util.Arrays.fill(digest, (byte) 0);
            return hex.toString();
        } catch (Exception e) {
            return null;
        }
    }
}
