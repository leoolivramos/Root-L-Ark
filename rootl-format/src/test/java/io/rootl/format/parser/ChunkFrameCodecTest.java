package io.rootl.format.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class ChunkFrameCodecTest {
    @Test
    void roundTripsChunkFrame() throws Exception {
        ChunkFrame frame = new ChunkFrame(0, 4, new byte[12], new byte[] {10, 20, 30, 40}, new byte[16]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        frame.writeTo(out);

        ChunkFrame parsed = ChunkFrame.readFrom(
                new ByteArrayInputStream(out.toByteArray()),
                0,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES
        );
        assertEquals(frame, parsed);
    }

    @Test
    void rejectsReorderedIndexAndOversizedChunk() throws Exception {
        ChunkFrame frame = new ChunkFrame(2, 4, new byte[12], new byte[] {1, 2, 3, 4}, new byte[16]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        frame.writeTo(out);
        byte[] raw = out.toByteArray();

        assertThrows(InvalidFormatException.class, () -> ChunkFrame.readFrom(
                new ByteArrayInputStream(raw), 1, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES));

        byte[] bloated = raw.clone();
        ByteBuffer.wrap(bloated).order(ByteOrder.BIG_ENDIAN).putInt(4, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES + 1);
        assertThrows(SecurityLimitExceededException.class, () -> ChunkFrame.readFrom(
                new ByteArrayInputStream(bloated), 2, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES));
    }
}
