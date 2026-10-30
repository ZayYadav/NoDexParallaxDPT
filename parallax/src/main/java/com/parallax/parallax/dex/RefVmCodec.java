package com.parallax.parallax.dex;

import com.parallax.parallax.Parallax;
import com.parallax.parallax.util.CryptoUtils;
import com.parallax.parallax.util.LogUtils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

/**
 * Seals reference-VM programs into assets/Parallax.vmr.
 *
 * Envelope: PVM5 + raw length + 12-byte nonce + AES-256-GCM.
 * Raw:      PVR5 + program count + per-program constant pools and per-call opcode stream.
 *
 * Pools travel inside the encrypted per-program blob so type/field/method descriptors are
 * never present as plaintext in the APK.
 */
public final class RefVmCodec {
    private static final byte[] ENVELOPE_MAGIC = {'P', 'V', 'M', '5'};
    private static final byte[] RAW_MAGIC = {'P', 'V', 'R', '5'};
    private static final String KEY_LABEL = "Parallax/refvm/encryption/v1/";
    private static final String AAD_PREFIX = "Parallax/refvm/payload/v1/";
    private static final String OPS_KEY_LABEL = "Parallax/refvm/ops/v1/";
    private static final String OPS_PROGRAM_LABEL = "Parallax/refvm/program/v1/";
    private static final String OPS_TAG_LABEL = "Parallax/refvm/tag/v1/";
    private static final int NONCE_SIZE = 12;
    private static final int OP_NONCE_SIZE = 8;
    private static final int OP_TAG_SIZE = 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    private RefVmCodec() {}

    public static void writeEncryptedPayload(File output, List<RefVmProgram> programs,
                                             byte[] encKey) throws IOException {
        if (encKey == null || encKey.length != 16) {
            throw new IOException("Reference VM requires the 16-byte APK build key");
        }
        String buildKey = Parallax.getBuildKey();
        if (buildKey == null || buildKey.isEmpty()) {
            throw new IOException("Parallax build key is missing; cannot seal reference VM payload");
        }
        byte[] raw = serialize(programs, encKey, buildKey);
        byte[] payloadKey = CryptoUtils.hmacSha256(encKey, KEY_LABEL + buildKey);
        byte[] nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        byte[] aad = (AAD_PREFIX + raw.length).getBytes(StandardCharsets.US_ASCII);
        byte[] ciphertext = CryptoUtils.aesGcmEncrypt(payloadKey, nonce, aad, raw);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(ENVELOPE_MAGIC);
            out.writeInt(raw.length);
            out.write(nonce);
            out.write(ciphertext);
        }
        Files.write(output.toPath(), buffer.toByteArray());
        LogUtils.info("Reference native VM payload AES-256-GCM sealed: methods=%d raw=%d encrypted=%d",
                programs.size(), raw.length, buffer.size());
        Arrays.fill(raw, (byte) 0);
        Arrays.fill(payloadKey, (byte) 0);
        Arrays.fill(aad, (byte) 0);
    }

    private static byte[] serialize(List<RefVmProgram> programs, byte[] encKey, String buildKey)
            throws IOException {
        byte[] opKey = CryptoUtils.hmacSha256(encKey, OPS_KEY_LABEL + buildKey);
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(buffer)) {
                out.write(RAW_MAGIC);
                out.writeInt(programs.size());
                for (RefVmProgram program : programs) {
                    out.writeInt(program.id);
                    out.writeShort(program.registers);
                    out.writeByte(program.instance ? 1 : 0);
                    out.writeByte(program.returnType);
                    out.writeShort(program.paramKinds.length);
                    out.writeShort(program.parameterRegisters);
                    for (int kind : program.paramKinds) out.writeByte(kind);

                    byte[] plain = encodePlain(program);
                    byte[] nonce = new byte[OP_NONCE_SIZE];
                    RANDOM.nextBytes(nonce);
                    byte[] programKey = CryptoUtils.hmacSha256(
                            opKey, OPS_PROGRAM_LABEL + program.id);
                    byte[] cipher = xorStream(programKey, nonce, plain);
                    byte[] tagMaterial = concat(
                            OPS_TAG_LABEL.getBytes(StandardCharsets.US_ASCII), nonce, cipher);
                    byte[] tag = CryptoUtils.hmacSha256(programKey, tagMaterial);

                    out.writeInt(plain.length);
                    out.write(nonce);
                    out.write(tag, 0, OP_TAG_SIZE);
                    out.write(cipher);

                    Arrays.fill(programKey, (byte) 0);
                    Arrays.fill(plain, (byte) 0);
                    Arrays.fill(cipher, (byte) 0);
                    Arrays.fill(tag, (byte) 0);
                    Arrays.fill(tagMaterial, (byte) 0);
                }
            }
            return buffer.toByteArray();
        } finally {
            Arrays.fill(opKey, (byte) 0);
        }
    }

    private static byte[] encodePlain(RefVmProgram program) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.writeShort(program.pools.strings.size());
            for (String value : program.pools.strings) writeText(out, value);
            out.writeShort(program.pools.types.size());
            for (String value : program.pools.types) writeText(out, value);
            out.writeShort(program.pools.fields.size());
            for (RefVmProgram.FieldRef field : program.pools.fields) {
                writeText(out, field.cls);
                writeText(out, field.name);
                writeText(out, field.type);
            }
            out.writeShort(program.pools.methods.size());
            for (RefVmProgram.MethodRef method : program.pools.methods) {
                writeText(out, method.cls);
                writeText(out, method.name);
                writeText(out, method.params);
                writeText(out, method.ret);
            }
            out.writeInt(program.ops.size());
            for (RefVmProgram.Op op : program.ops) {
                out.writeByte(op.opcode);
                out.writeByte(op.a);
                out.writeByte(op.b);
                out.writeByte(op.c);
                out.writeByte(op.d);
                out.writeByte(op.e);
                out.writeShort(0);
                out.writeInt(op.imm);
                out.writeInt(op.target);
            }
        }
        return buffer.toByteArray();
    }

    private static void writeText(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 65535) throw new IOException("Reference VM text constant too large");
        out.writeShort(bytes.length);
        out.write(bytes);
    }

    private static byte[] xorStream(byte[] key, byte[] nonce, byte[] input) {
        byte[] output = new byte[input.length];
        for (int offset = 0, counter = 0; offset < input.length; ++counter) {
            byte[] block = CryptoUtils.hmacSha256(key, concat(nonce, be32(counter)));
            int take = Math.min(block.length, input.length - offset);
            for (int i = 0; i < take; ++i) output[offset + i] = (byte) (input[offset + i] ^ block[i]);
            offset += take;
        }
        return output;
    }

    private static byte[] be32(int value) {
        return new byte[]{
                (byte) (value >>> 24), (byte) (value >>> 16),
                (byte) (value >>> 8), (byte) value
        };
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }
}
