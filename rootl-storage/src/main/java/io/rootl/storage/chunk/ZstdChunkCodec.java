package io.rootl.storage.chunk;

import com.github.luben.zstd.Zstd;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.util.Objects;

/** Compressor e descompressor Zstandard com limites rígidos por chunk para prevenir exaustão de memória (zip-bomb). */
public final class ZstdChunkCodec {
    private static final int DEFAULT_COMPRESSION_LEVEL = 3;

    private ZstdChunkCodec() {
    }

    public static byte[] compress(byte[] input) {
        Objects.requireNonNull(input, "input must not be null");
        return Zstd.compress(input, DEFAULT_COMPRESSION_LEVEL);
    }

    public static byte[] decompress(byte[] compressed, int maxOutputBytes) {
        Objects.requireNonNull(compressed, "compressed must not be null");
        if (maxOutputBytes < 0 || maxOutputBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("Invalid maxOutputBytes for decompression: " + maxOutputBytes);
        }
        if (compressed.length == 0) {
            throw new InvalidFormatException("Empty Zstd frame");
        }

        long declaredSize = Zstd.getFrameContentSize(compressed);
        if (declaredSize < 0) {
            throw new InvalidFormatException("Missing or invalid Zstd frame content size");
        }
        if (declaredSize > maxOutputBytes) {
            throw new SecurityLimitExceededException(
                    "Zstd decompressed size exceeds chunk limit: " + declaredSize + " > " + maxOutputBytes);
        }

        int expectedLen = (int) declaredSize;
        byte[] output = new byte[expectedLen];
        long result = Zstd.decompress(output, compressed);
        if (Zstd.isError(result)) {
            throw new InvalidFormatException("Zstd decompression failed: " + Zstd.getErrorName(result));
        }
        if (result != expectedLen) {
            throw new InvalidFormatException("Zstd decompressed length mismatch");
        }
        return output;
    }
}
