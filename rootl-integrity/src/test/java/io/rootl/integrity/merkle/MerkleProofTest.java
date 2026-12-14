package io.rootl.integrity.merkle;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class MerkleProofTest {
    @Test
    void generatesAndVerifiesProofsForOddAndEvenTrees() throws Exception {
        Sha256MerkleTree tree = new Sha256MerkleTree();
        for (int count : List.of(1, 2, 3, 4, 5, 7, 8, 9)) {
            List<byte[]> leaves = new java.util.ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                leaves.add(sha256("leaf-" + count + "-" + i));
            }
            byte[] expectedRoot = tree.computeRoot(leaves);
            for (int idx = 0; idx < count; idx++) {
                MerkleProof proof = tree.generateProof(leaves, idx);
                assertArrayEquals(expectedRoot, proof.expectedRoot());
                assertTrue(tree.verifyProof(proof), "Proof failed for count=" + count + ", idx=" + idx);
            }
        }
    }

    @Test
    void rejectsTamperedLeafOrRootInProof() throws Exception {
        Sha256MerkleTree tree = new Sha256MerkleTree();
        List<byte[]> leaves = List.of(sha256("a"), sha256("b"), sha256("c"), sha256("d"), sha256("e"));
        MerkleProof validProof = tree.generateProof(leaves, 2);

        byte[] tamperedLeaf = validProof.leafHash();
        tamperedLeaf[0] ^= 0x01;
        MerkleProof badLeafProof = new MerkleProof(
                validProof.leafIndex(), validProof.totalLeaves(), tamperedLeaf,
                validProof.expectedRoot(), validProof.steps());
        assertFalse(tree.verifyProof(badLeafProof));

        byte[] tamperedRoot = validProof.expectedRoot();
        tamperedRoot[31] ^= 0x01;
        MerkleProof badRootProof = new MerkleProof(
                validProof.leafIndex(), validProof.totalLeaves(), validProof.leafHash(),
                tamperedRoot, validProof.steps());
        assertFalse(tree.verifyProof(badRootProof));
    }

    @Test
    void globalMerkleRootIsIndependentOfManifestEntryOrder() throws Exception {
        Sha256MerkleTree tree = new Sha256MerkleTree();
        ObjectMetadata e1 = new ObjectMetadata(
                new ObjectId(new UUID(0x0000000000000001L, 1L)),
                "b.txt", "text/plain", 10, 10, 1L, 1L,
                CompressionAlgorithm.NONE, 1, 100L, sha256("root-1"));
        ObjectMetadata e2 = new ObjectMetadata(
                new ObjectId(new UUID(0x0000000000000002L, 2L)),
                "a.txt", "text/plain", 20, 20, 1L, 1L,
                CompressionAlgorithm.NONE, 1, 200L, sha256("root-2"));

        assertArrayEquals(
                tree.computeGlobalRoot(List.of(e1, e2)),
                tree.computeGlobalRoot(List.of(e2, e1))
        );
    }

    private static byte[] sha256(String value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    }
}
