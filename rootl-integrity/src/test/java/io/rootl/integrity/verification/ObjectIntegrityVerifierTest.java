package io.rootl.integrity.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.integrity.hash.ChunkLeafDigest;
import io.rootl.integrity.merkle.Sha256MerkleTree;
import io.rootl.integrity.verification.ObjectIntegrityVerifier.ChunkRecord;
import java.util.List;
import org.junit.jupiter.api.Test;

class ObjectIntegrityVerifierTest {
    @Test
    void verifiesMultiChunkAndEmptyObjectsAndDetectsGranularChunkTampering() {
        Sha256MerkleTree merkle = new Sha256MerkleTree();
        ObjectIntegrityVerifier verifier = new ObjectIntegrityVerifier(merkle);

        ObjectId id = ObjectId.random();
        byte[] nonce0 = new byte[12];
        byte[] ct0 = new byte[] {1, 2, 3, 4};
        byte[] tag0 = new byte[16];
        tag0[0] = 0x11;

        byte[] nonce1 = new byte[12];
        nonce1[11] = 1;
        byte[] ct1 = new byte[] {5, 6, 7};
        byte[] tag1 = new byte[16];
        tag1[0] = 0x22;

        byte[] root = merkle.computeRoot(List.of(
                ChunkLeafDigest.forChunk(id, 0, ct0, tag0),
                ChunkLeafDigest.forChunk(id, 1, ct1, tag1)
        ));
        ObjectMetadata meta = new ObjectMetadata(
                id, "docs/sample.bin", "application/octet-stream",
                7L, 7L, 1L, 1L, CompressionAlgorithm.NONE, 2, 128L, root);

        List<ChunkRecord> chunks = List.of(
                new ChunkRecord(0, 4, nonce0, ct0, tag0, 44),
                new ChunkRecord(1, 3, nonce1, ct1, tag1, 43)
        );
        ObjectIntegrityVerdict valid = verifier.verifyObject(
                meta,
                chunks::get,
                (idx, nonce, ctWithTag, plainLen) -> plainLen);
        assertTrue(valid.valid());
        assertEquals(2, valid.chunksVerified());
        assertEquals(87L, valid.encodedBytes());

        // Tamper chunk 1 -> must report chunkIndex 1 failure when AEAD fails
        ObjectIntegrityVerdict authFailure = verifier.verifyObject(
                meta,
                chunks::get,
                (idx, nonce, ctWithTag, plainLen) -> {
                    if (idx == 1) {
                        throw new AuthenticationFailedException("GCM tag mismatch");
                    }
                    return plainLen;
                });
        assertFalse(authFailure.valid());
        assertEquals(1, authFailure.failedChunkIndex());

        // Merkle-only check with tampered ciphertext byte in chunk 0
        byte[] tamperedCt0 = ct0.clone();
        tamperedCt0[0] ^= 0x01;
        List<ChunkRecord> tamperedChunks = List.of(
                new ChunkRecord(0, 4, nonce0, tamperedCt0, tag0, 44),
                chunks.get(1)
        );
        ObjectIntegrityVerdict merkleFailure = verifier.verifyObject(meta, tamperedChunks::get, null);
        assertFalse(merkleFailure.valid());

        // Empty object check
        ObjectId emptyId = ObjectId.random();
        ObjectMetadata emptyMeta = new ObjectMetadata(
                emptyId, "empty.txt", "text/plain",
                0L, 0L, 1L, 1L, CompressionAlgorithm.NONE, 0, 215L,
                ChunkLeafDigest.forEmptyObject(emptyId));
        ObjectIntegrityVerdict emptyVerdict = verifier.verifyObject(
                emptyMeta, idx -> { throw new AssertionError("Should not read chunks"); }, null);
        assertTrue(emptyVerdict.valid());
    }
}
