package io.rootl.format.header;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.WrappedKey;
import org.junit.jupiter.api.Test;

class KeyEnvelopeTest {
    @Test
    void roundTripsBinaryAndWrappedKey() {
        WrappedKey wrapped = new WrappedKey(
                FormatConstants.WRAP_AES_256_GCM,
                new byte[12],
                new byte[32],
                new byte[16]
        );
        KeyEnvelope envelope = KeyEnvelope.fromWrappedKey(wrapped);
        byte[] raw = envelope.toBytes();
        assertEquals(FormatConstants.KEY_ENVELOPE_BYTES, raw.length);

        KeyEnvelope parsed = KeyEnvelope.fromBytes(raw);
        assertEquals(envelope, parsed);
        assertEquals(wrapped, parsed.toWrappedKey());
    }

    @Test
    void rejectsNonZeroReservedBytes() {
        byte[] raw = new KeyEnvelope(1, new byte[12], new byte[32], new byte[16]).toBytes();
        raw[2] = 0x01;
        assertThrows(InvalidFormatException.class, () -> KeyEnvelope.fromBytes(raw));
    }
}
