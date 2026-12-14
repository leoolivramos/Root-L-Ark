package io.rootl.storage.chunk;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.CorruptedContainerException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.format.parser.ChunkFrame;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Lê e autentica em streaming os registros {@link ChunkFrame} sequenciais de um objeto,
 * conferindo a contagem de blocos e o tamanho original reconstruído.
 */
public final class ObjectChunkReader {
    private ObjectChunkReader() {
    }

    public static void readObject(
            InputStream frameIn,
            OutputStream destination,
            int chunkSizeBytes,
            CompressionAlgorithm compression,
            int expectedChunkCount,
            long expectedOriginalSize,
            ChunkOpener opener,
            ChunkLeafObserver leafObserver
    ) throws IOException {
        Objects.requireNonNull(frameIn, "frameIn must not be null");
        Objects.requireNonNull(destination, "destination must not be null");
        Objects.requireNonNull(compression, "compression must not be null");
        Objects.requireNonNull(opener, "opener must not be null");

        if (chunkSizeBytes < ContainerLimits.MIN_CHUNK_SIZE_BYTES
                || chunkSizeBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("Invalid chunkSizeBytes: " + chunkSizeBytes);
        }
        if (expectedChunkCount < 0 || expectedOriginalSize < 0) {
            throw new IllegalArgumentException("expectedChunkCount and expectedOriginalSize must be non-negative");
        }

        long totalWritten = 0;
        for (int i = 0; i < expectedChunkCount; i++) {
            ChunkFrame frame = ChunkFrame.readFrom(frameIn, i, chunkSizeBytes);
            if (leafObserver != null) {
                leafObserver.onChunk(frame);
            }

            byte[] payload = opener.open(i, frame.nonce(), frame.ciphertextWithTag(), frame.plaintextLength());
            byte[] plaintext = compression == CompressionAlgorithm.ZSTD
                    ? ZstdChunkCodec.decompress(payload, chunkSizeBytes)
                    : payload;

            totalWritten += plaintext.length;
            if (totalWritten > expectedOriginalSize) {
                throw new CorruptedContainerException(
                        "Decompressed object exceeds expected originalSize: " + expectedOriginalSize);
            }
            destination.write(plaintext);
        }

        if (totalWritten != expectedOriginalSize) {
            throw new CorruptedContainerException(
                    "Reconstructed size mismatch: expected " + expectedOriginalSize + ", got " + totalWritten);
        }
    }
}
