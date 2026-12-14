package io.rootl.crypto.encryption;

import io.rootl.core.domain.ContainerLimits;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Construtor determinístico de nonces de 96 bits por chunk:
 * 4 bytes de prefixo aleatório do objeto seguidos de 8 bytes do índice em Big-Endian.
 */
public final class ChunkNonce {
    public static final int PREFIX_BYTES = 4;

    private ChunkNonce() {
    }

    public static byte[] forChunk(byte[] objectNoncePrefix, long chunkIndex) {
        Objects.requireNonNull(objectNoncePrefix, "objectNoncePrefix must not be null");
        if (objectNoncePrefix.length != PREFIX_BYTES) {
            throw new IllegalArgumentException("objectNoncePrefix must be 4 bytes");
        }
        if (chunkIndex < 0) {
            throw new IllegalArgumentException("chunkIndex must be non-negative");
        }
        ByteBuffer buf = ByteBuffer.allocate(ContainerLimits.GCM_NONCE_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(objectNoncePrefix);
        buf.putLong(chunkIndex);
        return buf.array();
    }
}
