package io.rootl.storage.chunk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.CorruptedContainerException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.format.parser.ChunkFrame;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class ObjectChunkStreamTest {
    private static final ChunkSealer PASSTHROUGH_SEALER = (idx, payload) ->
            new ChunkFrame(idx, payload.length, new byte[12], payload, new byte[16]);
    private static final ChunkOpener PASSTHROUGH_OPENER = (idx, nonce, ctWithTag, plainLen) -> {
        byte[] out = new byte[plainLen];
        System.arraycopy(ctWithTag, 0, out, 0, plainLen);
        return out;
    };

    @Test
    void streamsEmptyObjectWithoutChunks() throws Exception {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        ObjectChunkWriter.WriteResult result = ObjectChunkWriter.writeObject(
                InputStream.nullInputStream(),
                encoded,
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.ZSTD,
                PASSTHROUGH_SEALER,
                null
        );

        assertEquals(0, result.chunkCount());
        assertEquals(0L, result.originalSize());
        assertEquals(0L, encoded.size());

        ByteArrayOutputStream restored = new ByteArrayOutputStream();
        ObjectChunkReader.readObject(
                new ByteArrayInputStream(encoded.toByteArray()),
                restored,
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.ZSTD,
                0,
                0L,
                PASSTHROUGH_OPENER,
                null
        );
        assertEquals(0, restored.size());
    }

    @Test
    void streamsMultiChunkRandomDataEvenWithZstdEnabled() throws Exception {
        // 150 KiB incompressible random bytes across 3 chunks (64 KiB chunk size)
        byte[] original = new byte[150 * 1024];
        new Random(42L).nextBytes(original);

        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        AtomicInteger observedWrites = new AtomicInteger();
        ObjectChunkWriter.WriteResult result = ObjectChunkWriter.writeObject(
                new ByteArrayInputStream(original),
                encoded,
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.ZSTD,
                PASSTHROUGH_SEALER,
                frame -> observedWrites.incrementAndGet()
        );

        assertTrue(result.chunkCount() >= 3);
        assertEquals(result.chunkCount(), observedWrites.get());
        assertEquals(original.length, result.originalSize());

        ByteArrayOutputStream restored = new ByteArrayOutputStream();
        ObjectChunkReader.readObject(
                new ByteArrayInputStream(encoded.toByteArray()),
                restored,
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.ZSTD,
                result.chunkCount(),
                result.originalSize(),
                PASSTHROUGH_OPENER,
                null
        );
        assertArrayEquals(original, restored.toByteArray());
    }

    @Test
    void detectsOriginalSizeMismatch() throws Exception {
        byte[] data = "abc123".getBytes();
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        ObjectChunkWriter.writeObject(
                new ByteArrayInputStream(data),
                encoded,
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.NONE,
                PASSTHROUGH_SEALER,
                null
        );

        assertThrows(CorruptedContainerException.class, () -> ObjectChunkReader.readObject(
                new ByteArrayInputStream(encoded.toByteArray()),
                new ByteArrayOutputStream(),
                ContainerLimits.MIN_CHUNK_SIZE_BYTES,
                CompressionAlgorithm.NONE,
                1,
                data.length + 1,
                PASSTHROUGH_OPENER,
                null
        ));
    }
}
