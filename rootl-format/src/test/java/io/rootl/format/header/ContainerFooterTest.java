package io.rootl.format.header;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import org.junit.jupiter.api.Test;

class ContainerFooterTest {
    @Test
    void serializesAndParsesFooterDeterministically() {
        ContainerFooter footer = new ContainerFooter(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                5,
                ContainerFooter.EXPECTED_MANIFEST_OFFSET,
                256L,
                4096L
        );
        byte[] raw = footer.toBytes();
        assertEquals(FormatConstants.FOOTER_BYTES, raw.length);
        assertEquals(footer, ContainerFooter.fromBytes(raw));
    }

    @Test
    void rejectsCorruptEndMagicAndInvalidBounds() {
        byte[] raw = new ContainerFooter(1, 0, 0, ContainerFooter.EXPECTED_MANIFEST_OFFSET, 100L, 0L).toBytes();
        raw[0] = 'X';
        assertThrows(InvalidFormatException.class, () -> ContainerFooter.fromBytes(raw));

        assertThrows(SecurityLimitExceededException.class,
                () -> new ContainerFooter(1, 0, 0, ContainerFooter.EXPECTED_MANIFEST_OFFSET, 10L, 0L));
    }
}
