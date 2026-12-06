package io.rootl.crypto.encryption;

import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Builds canonical Additional Authenticated Data (AAD) for each object chunk,
 * binding container, version, object identity, chunk order, length, and compression.
 */
public final class ChunkAad {
    private static final byte[] DOMAIN_TAG = "ROOTL-CHUNK-V1".getBytes(StandardCharsets.US_ASCII);
    private static final int TOTAL_BYTES = DOMAIN_TAG.length + 2 + 2 + 16 + 16 + 4 + 4 + 1;

    private ChunkAad() {
    }

    public static byte[] build(
            int formatMajor,
            int formatMinor,
            ContainerId containerId,
            ObjectId objectId,
            int chunkIndex,
            int plaintextLength,
            CompressionAlgorithm compression
    ) {
        Objects.requireNonNull(containerId, "containerId must not be null");
        Objects.requireNonNull(objectId, "objectId must not be null");
        Objects.requireNonNull(compression, "compression must not be null");
        if (chunkIndex < 0 || plaintextLength < 0) {
            throw new IllegalArgumentException("chunkIndex and plaintextLength must be non-negative");
        }

        ByteBuffer buf = ByteBuffer.allocate(TOTAL_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(DOMAIN_TAG);
        buf.putShort((short) formatMajor);
        buf.putShort((short) formatMinor);
        buf.put(containerId.toBytes());
        buf.put(objectId.toBytes());
        buf.putInt(chunkIndex);
        buf.putInt(plaintextLength);
        buf.put((byte) compression.code());
        return buf.array();
    }
}
