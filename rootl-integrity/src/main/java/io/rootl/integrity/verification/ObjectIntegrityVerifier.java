package io.rootl.integrity.verification;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.integrity.hash.ChunkLeafDigest;
import io.rootl.integrity.merkle.Sha256MerkleTree;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Verificador em streaming por objeto e por chunk, combinando validação da árvore de Merkle SHA-256
 * com checagem opcional da autenticação AEAD e do tamanho reconstruído.
 */
public final class ObjectIntegrityVerifier {
    public record ChunkRecord(
            int chunkIndex,
            int plaintextLength,
            byte[] nonce,
            byte[] ciphertext,
            byte[] authTag,
            long encodedBytes
    ) {
        public ChunkRecord {
            Objects.requireNonNull(nonce, "nonce must not be null");
            Objects.requireNonNull(ciphertext, "ciphertext must not be null");
            Objects.requireNonNull(authTag, "authTag must not be null");
            if (chunkIndex < 0 || plaintextLength < 0 || encodedBytes < 0) {
                throw new IllegalArgumentException("Chunk indices and sizes must be non-negative");
            }
            if (nonce.length != ContainerLimits.GCM_NONCE_BYTES) {
                throw new IllegalArgumentException("nonce must be 12 bytes");
            }
            if (ciphertext.length != plaintextLength) {
                throw new IllegalArgumentException("ciphertext length must equal plaintextLength");
            }
            if (authTag.length != ContainerLimits.GCM_TAG_BYTES) {
                throw new IllegalArgumentException("authTag must be 16 bytes");
            }
            nonce = nonce.clone();
            ciphertext = ciphertext.clone();
            authTag = authTag.clone();
        }

        public byte[] ciphertextWithTag() {
            byte[] combined = new byte[ciphertext.length + authTag.length];
            System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
            System.arraycopy(authTag, 0, combined, ciphertext.length, authTag.length);
            return combined;
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }

        @Override
        public byte[] ciphertext() {
            return ciphertext.clone();
        }

        @Override
        public byte[] authTag() {
            return authTag.clone();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ChunkRecord that)) return false;
            return chunkIndex == that.chunkIndex
                    && plaintextLength == that.plaintextLength
                    && encodedBytes == that.encodedBytes
                    && Arrays.equals(nonce, that.nonce)
                    && Arrays.equals(ciphertext, that.ciphertext)
                    && Arrays.equals(authTag, that.authTag);
        }

        @Override
        public int hashCode() {
            int result = Objects.hash(chunkIndex, plaintextLength, encodedBytes);
            result = 31 * result + Arrays.hashCode(nonce);
            result = 31 * result + Arrays.hashCode(ciphertext);
            result = 31 * result + Arrays.hashCode(authTag);
            return result;
        }
    }

    @FunctionalInterface
    public interface ChunkSource {
        ChunkRecord readNextChunk(int expectedChunkIndex) throws IOException;
    }

    @FunctionalInterface
    public interface ChunkContentVerifier {
        /** Autentica (e descomprime, quando aplicável) o chunk, retornando o tamanho do texto claro reconstruído. */
        int verifyAndMeasurePlaintext(int chunkIndex, byte[] nonce, byte[] ciphertextWithTag, int plaintextLength);
    }

    private final Sha256MerkleTree merkleTree;

    public ObjectIntegrityVerifier() {
        this(new Sha256MerkleTree());
    }

    public ObjectIntegrityVerifier(Sha256MerkleTree merkleTree) {
        this.merkleTree = Objects.requireNonNull(merkleTree, "merkleTree must not be null");
    }

    public ObjectIntegrityVerdict verifyObject(
            ObjectMetadata entry,
            ChunkSource chunkSource,
            ChunkContentVerifier contentVerifier
    ) {
        Objects.requireNonNull(entry, "entry must not be null");
        Objects.requireNonNull(chunkSource, "chunkSource must not be null");

        if (entry.chunkCount() == 0) {
            byte[] computed = ChunkLeafDigest.forEmptyObject(entry.objectId());
            if (entry.originalSize() != 0 || entry.storedSize() != 0) {
                return failure(entry, 0, 0L, computed, null,
                        "Empty object (0 chunks) has non-zero declared sizes");
            }
            if (!MessageDigest.isEqual(computed, entry.objectMerkleRoot())) {
                return failure(entry, 0, 0L, computed, null,
                        "Empty object Merkle root mismatch");
            }
            return new ObjectIntegrityVerdict(
                    entry.objectId(),
                    entry.relativePath(),
                    true,
                    0,
                    0,
                    0L,
                    entry.objectMerkleRoot(),
                    computed,
                    null,
                    null
            );
        }

        List<byte[]> leafDigests = new ArrayList<>(entry.chunkCount());
        long totalStored = 0L;
        long totalOriginal = 0L;
        long totalEncoded = 0L;
        int verifiedCount = 0;

        for (int i = 0; i < entry.chunkCount(); i++) {
            try {
                ChunkRecord chunk = chunkSource.readNextChunk(i);
                if (chunk == null) {
                    return failure(entry, verifiedCount, totalEncoded, null, i, "Unexpected end of chunk stream");
                }
                if (chunk.chunkIndex() != i) {
                    return failure(entry, verifiedCount, totalEncoded, null, i,
                            "Chunk index mismatch: expected " + i + ", got " + chunk.chunkIndex());
                }

                byte[] leaf = ChunkLeafDigest.forChunk(entry.objectId(), i, chunk.ciphertext(), chunk.authTag());
                leafDigests.add(leaf);

                if (contentVerifier != null) {
                    int plainBytes = contentVerifier.verifyAndMeasurePlaintext(
                            i, chunk.nonce(), chunk.ciphertextWithTag(), chunk.plaintextLength());
                    totalOriginal += plainBytes;
                }

                totalStored += chunk.plaintextLength();
                totalEncoded += chunk.encodedBytes();
                verifiedCount++;
            } catch (IOException | RuntimeException ex) {
                return failure(entry, verifiedCount, totalEncoded, null, i,
                        ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName());
            }
        }

        if (totalStored != entry.storedSize()) {
            return failure(entry, verifiedCount, totalEncoded, null, null,
                    "Stored size mismatch: expected " + entry.storedSize() + ", got " + totalStored);
        }
        if (contentVerifier != null && totalOriginal != entry.originalSize()) {
            return failure(entry, verifiedCount, totalEncoded, null, null,
                    "Original size mismatch: expected " + entry.originalSize() + ", got " + totalOriginal);
        }

        byte[] computedRoot = merkleTree.computeRoot(leafDigests);
        if (!MessageDigest.isEqual(computedRoot, entry.objectMerkleRoot())) {
            return failure(entry, verifiedCount, totalEncoded, computedRoot, null,
                    "Object Merkle root mismatch");
        }

        return new ObjectIntegrityVerdict(
                entry.objectId(),
                entry.relativePath(),
                true,
                verifiedCount,
                entry.chunkCount(),
                totalEncoded,
                entry.objectMerkleRoot(),
                computedRoot,
                null,
                null
        );
    }

    private static ObjectIntegrityVerdict failure(
            ObjectMetadata entry,
            int chunksVerified,
            long encodedBytes,
            byte[] computedRoot,
            Integer failedChunkIndex,
            String reason
    ) {
        return new ObjectIntegrityVerdict(
                entry.objectId(),
                entry.relativePath(),
                false,
                chunksVerified,
                entry.chunkCount(),
                encodedBytes,
                entry.objectMerkleRoot(),
                computedRoot,
                failedChunkIndex,
                reason
        );
    }
}
