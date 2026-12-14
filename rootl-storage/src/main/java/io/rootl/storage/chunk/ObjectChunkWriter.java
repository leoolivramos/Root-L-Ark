package io.rootl.storage.chunk;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.format.parser.ChunkFrame;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Lê uma fonte de dados em streaming dividindo-a em chunks limitados, aplicando compressão Zstd
 * opcional antes da cifragem AEAD sem carregar o arquivo inteiro na memória.
 */
public final class ObjectChunkWriter {
    private ObjectChunkWriter() {
    }

    public record WriteResult(
            int chunkCount,
            long originalSize,
            long storedSize,
            long encodedBytes
    ) {
    }

    public static WriteResult writeObject(
            InputStream source,
            OutputStream frameOut,
            int chunkSizeBytes,
            CompressionAlgorithm compression,
            ChunkSealer sealer,
            ChunkLeafObserver leafObserver
    ) throws IOException {
        Objects.requireNonNull(source, "source must not be null");
        Objects.requireNonNull(frameOut, "frameOut must not be null");
        Objects.requireNonNull(compression, "compression must not be null");
        Objects.requireNonNull(sealer, "sealer must not be null");

        if (chunkSizeBytes < ContainerLimits.MIN_CHUNK_SIZE_BYTES
                || chunkSizeBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("Invalid chunkSizeBytes: " + chunkSizeBytes);
        }

        int readLimit = compression == CompressionAlgorithm.ZSTD
                ? chunkSizeBytes - Math.max(512, chunkSizeBytes / 64)
                : chunkSizeBytes;

        byte[] buffer = new byte[readLimit];
        int chunkIndex = 0;
        long originalSize = 0;
        long storedSize = 0;
        long encodedBytes = 0;

        while (true) {
            int bytesRead = readUpTo(source, buffer, readLimit);
            if (bytesRead == 0) {
                break;
            }
            byte[] rawChunk = bytesRead == buffer.length ? buffer : Arrays.copyOf(buffer, bytesRead);
            byte[] payload = compression == CompressionAlgorithm.ZSTD
                    ? ZstdChunkCodec.compress(rawChunk)
                    : rawChunk;

            ChunkFrame frame = sealer.seal(chunkIndex, payload);
            frame.writeTo(frameOut);
            if (leafObserver != null) {
                leafObserver.onChunk(frame);
            }

            originalSize += bytesRead;
            storedSize += payload.length;
            encodedBytes += frame.totalEncodedBytes();
            chunkIndex++;
        }

        return new WriteResult(chunkIndex, originalSize, storedSize, encodedBytes);
    }

    private static int readUpTo(InputStream in, byte[] buffer, int maxBytes) throws IOException {
        int offset = 0;
        while (offset < maxBytes) {
            int n = in.read(buffer, offset, maxBytes - offset);
            if (n == -1) {
                break;
            }
            offset += n;
        }
        return offset;
    }
}
