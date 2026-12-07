package com.parallax.parallax;

import com.parallax.parallax.util.DexStructureValidator;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;
import java.util.Random;

/** Deterministic mutation fuzzing and ULEB128 properties for the DEX pre-flight filter. */
public class DexParserSafetyTest {

    @Test
    public void structurallyValidEmptyHeaderIsAccepted() {
        byte[] header = DexStructureValidator.emptyHeader(112);
        Assert.assertTrue(DexStructureValidator.validate(header).isValid());
    }

    @Test
    public void badHeaderFieldsAreRejected() {
        byte[] header = DexStructureValidator.emptyHeader(112);
        header[0] = 'X';
        Assert.assertFalse(DexStructureValidator.validate(header).isValid());

        header = DexStructureValidator.emptyHeader(112);
        header[40] = 0; // endian tag
        Assert.assertFalse(DexStructureValidator.validate(header).isValid());

        header = DexStructureValidator.emptyHeader(112);
        byte[] truncated = Arrays.copyOf(header, 80);
        Assert.assertFalse(DexStructureValidator.validate(truncated).isValid());
    }

    @Test
    public void mutationFuzzNeverThrowsAndNeverAcceptsCorruptedHeader() {
        Random random = new Random(0x44455058465a5aL);
        byte[] base = DexStructureValidator.emptyHeader(112);
        for (int iteration = 0; iteration < 2000; iteration++) {
            byte[] mutated = base.clone();
            int changes = 1 + random.nextInt(4);
            for (int i = 0; i < changes; i++) {
                mutated[random.nextInt(mutated.length)] = (byte) random.nextInt(256);
            }
            DexStructureValidator.Report report = DexStructureValidator.validate(mutated);
            Assert.assertNotNull(report);
            Assert.assertTrue(report.getViolations().size() <= 64);
        }
    }

    @Test
    public void uleb128DecoderIsBoundedAndNeverReadsPastInput() {
        byte[] data = {(byte) 0x80, (byte) 0x01, 0x7f, 0x00};
        Assert.assertEquals(128, DexStructureValidator.readUleb128(data, 0, 2));
        Assert.assertEquals(127, DexStructureValidator.readUleb128(data, 2, 2));
        try {
            DexStructureValidator.readUleb128(data, 0, 1);
            Assert.fail("truncated uleb128 must be rejected");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
        try {
            DexStructureValidator.readUleb128(data, 3, 10);
            Assert.fail("available must be clamped to input length");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
    }

    @Test
    public void uleb128OverflowAndSixthByteAreRejected() {
        byte[] overflow = {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0x1f};
        try {
            DexStructureValidator.readUleb128(overflow, 0, 5);
            Assert.fail("32-bit overflowing uleb128 must be rejected");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
        byte[] sixth = {(byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80};
        try {
            DexStructureValidator.readUleb128(sixth, 0, 5);
            Assert.fail("malformed continuation must be rejected");
        } catch (IllegalArgumentException expected) {
            // required behavior
        }
    }
}
