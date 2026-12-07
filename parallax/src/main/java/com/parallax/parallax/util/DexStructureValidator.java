package com.parallax.parallax.util;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Cheap strict pre-flight validation of raw DEX structure before dexlib2 parses it.
 *
 * <p>All offset arithmetic uses {@code long} so hostile 32-bit sizes cannot wrap.
 * This is a rejection filter, not a replacement for dexlib2's full parser.</p>
 */
public final class DexStructureValidator {

    private static final int HEADER_SIZE = 112;
    private static final long ENDIAN_TAG = 0x12345678L;

    private DexStructureValidator() {
    }

    public static final class Report {
        private final List<String> violations = new ArrayList<>();

        public List<String> getViolations() { return violations; }
        public boolean isValid() { return violations.isEmpty(); }

        private void add(String message) {
            if (violations.size() < 64) violations.add(message);
        }

        @Override
        public String toString() {
            return String.join("; ", violations);
        }
    }

    public static Report validate(byte[] dex) {
        Report report = new Report();
        if (dex == null) {
            report.add("dex is null");
            return report;
        }
        if (dex.length < HEADER_SIZE) {
            report.add("dex is shorter than the 112-byte header");
            return report;
        }
        if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n'
                || dex[7] != 0) {
            report.add("bad dex magic");
            return report;
        }
        for (int i = 4; i <= 6; i++) {
            if (dex[i] < '0' || dex[i] > '9') {
                report.add("bad dex version");
                return report;
            }
        }

        ByteBuffer in = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN);
        long fileSize = u32(in, 32);
        long headerSize = u32(in, 36);
        long endian = u32(in, 40);
        long mapOff = u32(in, 52);

        if (fileSize != dex.length) report.add("file_size does not match actual length");
        if (headerSize < HEADER_SIZE || headerSize > fileSize) report.add("invalid header_size");
        if (endian != ENDIAN_TAG) report.add("invalid endian_tag");

        checkSection(report, "string_ids", u32(in, 56), u32(in, 60), 4, headerSize, fileSize);
        checkSection(report, "type_ids", u32(in, 64), u32(in, 68), 4, headerSize, fileSize);
        checkSection(report, "proto_ids", u32(in, 72), u32(in, 76), 12, headerSize, fileSize);
        checkSection(report, "field_ids", u32(in, 80), u32(in, 84), 8, headerSize, fileSize);
        checkSection(report, "method_ids", u32(in, 88), u32(in, 92), 8, headerSize, fileSize);
        checkSection(report, "class_defs", u32(in, 96), u32(in, 100), 32, headerSize, fileSize);

        long dataSize = u32(in, 104);
        long dataOff = u32(in, 108);
        if (dataSize != 0 || dataOff != 0) {
            if (dataOff < headerSize || dataOff > fileSize || dataSize > fileSize - dataOff) {
                report.add("data section exceeds file boundaries");
            }
        }
        if (mapOff != 0) {
            // Guard against both a hostile header file_size and the actual byte array length.
            if (mapOff < headerSize || mapOff > fileSize || fileSize - mapOff < 4
                    || mapOff > dex.length || dex.length - mapOff < 4) {
                report.add("map_off outside file");
            } else {
                // ByteBuffer.wrap(array, offset, len) sets position=offset; absolute
                // getInt(0) would read the DEX magic, not the map count. Use a plain wrap.
                long mapItems = u32(ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN),
                        (int) mapOff);
                long available = Math.min(fileSize, dex.length) - mapOff;
                // map_list = uint32 size + size * map_item(12 bytes). The 4-byte
                // size field must be discounted before dividing by the item size.
                if (mapItems > (available - 4) / 12) {
                    report.add("map list exceeds file boundaries");
                }
            }
        }
        return report;
    }

    private static long u32(ByteBuffer in, int offset) {
        return Integer.toUnsignedLong(in.getInt(offset));
    }

    private static void checkSection(Report report, String name, long size, long off,
                                     int itemSize, long headerSize, long fileSize) {
        if (size == 0) {
            if (off != 0) report.add(name + " offset set with zero size");
            return;
        }
        if (off < headerSize || off > fileSize) {
            report.add(name + " offset outside file");
            return;
        }
        if (size > (fileSize - off) / itemSize) {
            report.add(name + " section exceeds file boundaries");
        }
    }

    /** Bounded ULEB128 decoder mirroring the native dex_file.cpp check. */
    public static long readUleb128(byte[] data, int offset, int available) {
        if (data == null || offset < 0 || available < 0 || offset > data.length
                || available > data.length - offset) {
            throw new IllegalArgumentException("invalid uleb128 bounds");
        }
        long result = 0;
        for (int i = 0; i < 5; i++) {
            if (i >= available) throw new IllegalArgumentException("truncated uleb128");
            int value = data[offset + i] & 0x7f;
            if (i == 4 && (data[offset + i] & 0x80) != 0) {
                throw new IllegalArgumentException("malformed uleb128 continuation");
            }
            if (value > (Integer.MAX_VALUE >>> (i * 7))) {
                throw new IllegalArgumentException("uleb128 overflow");
            }
            result |= ((long) value) << (i * 7);
            if ((data[offset + i] & 0x80) == 0) return result;
        }
        throw new IllegalArgumentException("malformed uleb128");
    }

    /** Build a structurally valid empty DEX header for tests and tooling. */
    public static byte[] emptyHeader(int fileSize) {
        ByteBuffer out = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        out.put("dex\n035\0".getBytes(StandardCharsets.US_ASCII));
        out.putInt(0);                 // checksum
        for (int i = 0; i < 20; i++) out.put((byte) 0); // signature
        out.putInt(fileSize);
        out.putInt(HEADER_SIZE);
        out.putInt((int) ENDIAN_TAG);
        return out.array();
    }
}
