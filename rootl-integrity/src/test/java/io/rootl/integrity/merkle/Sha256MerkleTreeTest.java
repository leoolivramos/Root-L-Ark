package io.rootl.integrity.merkle;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class Sha256MerkleTreeTest {
    @Test
    void merkleRootIsDeterministicAndSensitiveToOrder() throws Exception {
        Sha256MerkleTree tree = new Sha256MerkleTree();
        byte[] h1 = sha256("chunk-1");
        byte[] h2 = sha256("chunk-2");
        byte[] h3 = sha256("chunk-3");

        byte[] rootA = tree.computeRoot(List.of(h1, h2, h3));
        byte[] rootB = tree.computeRoot(List.of(h1, h2, h3));
        byte[] reordered = tree.computeRoot(List.of(h2, h1, h3));

        assertEquals(32, rootA.length);
        assertArrayEquals(rootA, rootB);
        assertFalse(Arrays.equals(rootA, reordered));
    }

    private static byte[] sha256(String value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    }
}
