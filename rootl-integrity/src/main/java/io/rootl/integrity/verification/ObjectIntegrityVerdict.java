package io.rootl.integrity.verification;

import io.rootl.core.model.ObjectId;
import java.util.Arrays;
import java.util.Objects;

/**
 * Parecer granular de verificação para um objeto armazenado e sua respectiva árvore de Merkle por chunks.
 */
public record ObjectIntegrityVerdict(
        ObjectId objectId,
        String relativePath,
        boolean valid,
        int chunksVerified,
        int expectedChunks,
        long encodedBytes,
        byte[] expectedMerkleRoot,
        byte[] computedMerkleRoot,
        Integer failedChunkIndex,
        String failureReason
) {
    public ObjectIntegrityVerdict {
        Objects.requireNonNull(objectId, "objectId must not be null");
        Objects.requireNonNull(relativePath, "relativePath must not be null");
        Objects.requireNonNull(expectedMerkleRoot, "expectedMerkleRoot must not be null");
        expectedMerkleRoot = expectedMerkleRoot.clone();
        computedMerkleRoot = computedMerkleRoot == null ? null : computedMerkleRoot.clone();
    }

    @Override
    public byte[] expectedMerkleRoot() {
        return expectedMerkleRoot.clone();
    }

    @Override
    public byte[] computedMerkleRoot() {
        return computedMerkleRoot == null ? null : computedMerkleRoot.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ObjectIntegrityVerdict that)) return false;
        return valid == that.valid
                && chunksVerified == that.chunksVerified
                && expectedChunks == that.expectedChunks
                && encodedBytes == that.encodedBytes
                && objectId.equals(that.objectId)
                && relativePath.equals(that.relativePath)
                && Arrays.equals(expectedMerkleRoot, that.expectedMerkleRoot)
                && Arrays.equals(computedMerkleRoot, that.computedMerkleRoot)
                && Objects.equals(failedChunkIndex, that.failedChunkIndex)
                && Objects.equals(failureReason, that.failureReason);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(objectId, relativePath, valid, chunksVerified, expectedChunks,
                encodedBytes, failedChunkIndex, failureReason);
        result = 31 * result + Arrays.hashCode(expectedMerkleRoot);
        result = 31 * result + Arrays.hashCode(computedMerkleRoot);
        return result;
    }
}
