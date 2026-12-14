package io.rootl.integrity.hash;

import io.rootl.core.model.ObjectId;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/** Calcula digests SHA-256 com separação de domínio para chunks cifrados e objetos vazios. */
public final class ChunkLeafDigest {
    private static final byte CHUNK_PREFIX = 0x00;
    private static final byte EMPTY_OBJECT_PREFIX = 0x02;

    private ChunkLeafDigest() {
    }

    public static byte[] forChunk(ObjectId objectId, int chunkIndex, byte[] ciphertext, byte[] authTag) {
        Objects.requireNonNull(objectId, "objectId must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        Objects.requireNonNull(authTag, "authTag must not be null");
        if (chunkIndex < 0) {
            throw new IllegalArgumentException("chunkIndex must be non-negative");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHUNK_PREFIX);
            digest.update(objectId.toBytes());
            ByteBuffer idxBuf = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(chunkIndex);
            digest.update(idxBuf.array());
            digest.update(ciphertext);
            digest.update(authTag);
            return digest.digest();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static byte[] forEmptyObject(ObjectId objectId) {
        Objects.requireNonNull(objectId, "objectId must not be null");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(EMPTY_OBJECT_PREFIX);
            digest.update(objectId.toBytes());
            return digest.digest();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
