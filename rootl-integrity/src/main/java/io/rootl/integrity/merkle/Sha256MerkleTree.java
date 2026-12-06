package io.rootl.integrity.merkle;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.ports.IntegrityTreePort;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Domain-separated SHA-256 Merkle tree (0x00 leaf prefix, 0x01 internal node prefix).
 * Odd nodes are promoted directly without duplication to avoid second-preimage ambiguity.
 */
public final class Sha256MerkleTree implements IntegrityTreePort {
    private static final byte LEAF_PREFIX = 0x00;
    private static final byte NODE_PREFIX = 0x01;
    private static final byte EMPTY_PREFIX = 0x02;

    @Override
    public byte[] computeRoot(List<byte[]> leafHashes) {
        Objects.requireNonNull(leafHashes, "leafHashes must not be null");
        if (leafHashes.isEmpty()) {
            return sha256(EMPTY_PREFIX);
        }

        List<byte[]> current = new ArrayList<>(leafHashes.size());
        for (byte[] leaf : leafHashes) {
            Objects.requireNonNull(leaf, "leaf hash must not be null");
            if (leaf.length != ContainerLimits.SHA256_BYTES) {
                throw new IllegalArgumentException("Expected 32-byte SHA-256 leaf hash");
            }
            current.add(sha256(LEAF_PREFIX, leaf));
        }

        while (current.size() > 1) {
            List<byte[]> next = new ArrayList<>((current.size() + 1) / 2);
            for (int i = 0; i < current.size(); i += 2) {
                if (i + 1 < current.size()) {
                    next.add(sha256(NODE_PREFIX, current.get(i), current.get(i + 1)));
                } else {
                    next.add(current.get(i));
                }
            }
            current = next;
        }
        return current.getFirst();
    }

    private static byte[] sha256(byte prefix, byte[]... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(prefix);
            for (byte[] part : parts) {
                digest.update(part);
            }
            return digest.digest();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
