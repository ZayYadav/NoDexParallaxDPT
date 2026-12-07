package com.parallax.parallax.util;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * SHA-256 artifact manifest with an Ed25519 signature over the canonical entry list.
 *
 * <p>The signing key is generated in-process; no production private key is embedded in
 * the protected application or in this repository. Verifiers must obtain the public key
 * from a trusted channel. This is supply-chain evidence, not client-side DRM.</p>
 */
public final class IntegrityManifest {

    public static final int FORMAT_VERSION = 1;

    private final Map<String, String> digests = new TreeMap<>();

    public void add(String logicalName, byte[] content) {
        if (logicalName == null || logicalName.isEmpty() || content == null) {
            throw new IllegalArgumentException("invalid manifest entry");
        }
        digests.put(logicalName, Base64.getEncoder().encodeToString(CryptoUtils.sha256(content)));
    }

    public Map<String, String> entries() {
        return new LinkedHashMap<>(digests);
    }

    /** Explicit sorted canonical form; independent of JSONObject map iteration order. */
    private static byte[] canonicalBytes(Map<String, String> digests) {
        StringBuilder body = new StringBuilder("{\"format_version\":")
                .append(FORMAT_VERSION).append(",\"entries\":{");
        boolean first = true;
        for (Map.Entry<String, String> entry : new TreeMap<>(digests).entrySet()) {
            if (!first) body.append(',');
            first = false;
            body.append(JSONObject.quote(entry.getKey())).append(':')
                    .append(JSONObject.quote(entry.getValue()));
        }
        body.append("}}");
        return body.toString().getBytes(StandardCharsets.UTF_8);
    }

    public JSONObject sign(PrivateKey signingKey) {
        byte[] body = canonicalBytes(digests);
        JSONObject out = new JSONObject();
        out.put("format_version", FORMAT_VERSION);
        out.put("entries", new JSONObject(digests));
        out.put("signature", Base64.getEncoder().encodeToString(CryptoUtils.ed25519Sign(signingKey, body)));
        return out;
    }

    public static IntegrityManifest verify(JSONObject signed, PublicKey verificationKey) {
        if (signed == null || verificationKey == null
                || signed.optInt("format_version", -1) != FORMAT_VERSION) {
            throw new IllegalArgumentException("unsupported manifest format");
        }
        String encoded = signed.optString("signature", "");
        if (encoded.isEmpty()) {
            throw new IllegalArgumentException("manifest is not signed");
        }
        JSONObject entries = signed.optJSONObject("entries");
        if (entries == null) {
            throw new IllegalArgumentException("manifest has no entries");
        }
        Map<String, String> parsed = new TreeMap<>();
        for (String name : entries.keySet()) {
            String digest = entries.optString(name, "");
            if (!digest.matches("[A-Za-z0-9+/]{43}=")) {
                throw new IllegalArgumentException("malformed digest for " + name);
            }
            parsed.put(name, digest);
        }
        byte[] signature;
        try {
            signature = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("malformed manifest signature", e);
        }
        if (!CryptoUtils.ed25519Verify(verificationKey, canonicalBytes(parsed), signature)) {
            throw new IllegalStateException("manifest signature is invalid");
        }

        IntegrityManifest result = new IntegrityManifest();
        result.digests.putAll(parsed);
        return result;
    }

    /** Convenience for CLI/gradle tooling that needs a fresh ephemeral signing key. */
    public static KeyPair ephemeralSigningKey() {
        return CryptoUtils.generateEd25519KeyPair();
    }
}
