package io.rootl.core.model;

import io.rootl.core.domain.ContainerLimits;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/** Entrada autenticada do manifesto com os metadados de um objeto armazenado no contêiner `.rootl`. */
public record ObjectMetadata(
        ObjectId objectId,
        String relativePath,
        String mimeType,
        long originalSize,
        long storedSize,
        long createdAtEpochMs,
        long modifiedAtEpochMs,
        CompressionAlgorithm compression,
        int chunkCount,
        long objectOffset,
        byte[] objectMerkleRoot
) {
    public ObjectMetadata {
        Objects.requireNonNull(objectId, "objectId must not be null");
        Objects.requireNonNull(relativePath, "relativePath must not be null");
        Objects.requireNonNull(mimeType, "mimeType must not be null");
        Objects.requireNonNull(compression, "compression must not be null");
        Objects.requireNonNull(objectMerkleRoot, "objectMerkleRoot must not be null");

        if (relativePath.isBlank()) {
            throw new IllegalArgumentException("relativePath must not be blank");
        }
        if (relativePath.getBytes(StandardCharsets.UTF_8).length > ContainerLimits.MAX_RELATIVE_PATH_BYTES) {
            throw new IllegalArgumentException("relativePath exceeds max UTF-8 length");
        }
        if (mimeType.getBytes(StandardCharsets.UTF_8).length > ContainerLimits.MAX_MIME_TYPE_BYTES) {
            throw new IllegalArgumentException("mimeType exceeds max UTF-8 length");
        }
        if (originalSize < 0 || storedSize < 0 || chunkCount < 0 || objectOffset < 0) {
            throw new IllegalArgumentException("Sizes, chunkCount, and objectOffset must be non-negative");
        }
        if (objectMerkleRoot.length != ContainerLimits.SHA256_BYTES) {
            throw new IllegalArgumentException("objectMerkleRoot must be 32 bytes");
        }
        objectMerkleRoot = objectMerkleRoot.clone();
    }

    @Override
    public byte[] objectMerkleRoot() {
        return objectMerkleRoot.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ObjectMetadata that)) return false;
        return originalSize == that.originalSize
                && storedSize == that.storedSize
                && createdAtEpochMs == that.createdAtEpochMs
                && modifiedAtEpochMs == that.modifiedAtEpochMs
                && chunkCount == that.chunkCount
                && objectOffset == that.objectOffset
                && objectId.equals(that.objectId)
                && relativePath.equals(that.relativePath)
                && mimeType.equals(that.mimeType)
                && compression == that.compression
                && Arrays.equals(objectMerkleRoot, that.objectMerkleRoot);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(objectId, relativePath, mimeType, originalSize, storedSize,
                createdAtEpochMs, modifiedAtEpochMs, compression, chunkCount, objectOffset);
        return 31 * result + Arrays.hashCode(objectMerkleRoot);
    }
}
