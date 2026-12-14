package io.rootl.integrity.merkle;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.core.ports.IntegrityTreePort;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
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

        List<byte[]> current = hashLeaves(leafHashes);
        while (current.size() > 1) {
            current = reduceLevel(current);
        }
        return current.getFirst();
    }

    /** Computes the container global Merkle root over object roots ordered by {@code objectId}. */
    public byte[] computeGlobalRoot(List<ObjectMetadata> entries) {
        Objects.requireNonNull(entries, "entries must not be null");
        List<byte[]> sortedObjectRoots = entries.stream()
                .sorted(Comparator.comparing(e -> e.objectId().value()))
                .map(ObjectMetadata::objectMerkleRoot)
                .toList();
        return computeRoot(sortedObjectRoots);
    }

    /** Generates an inclusion proof for the leaf at {@code leafIndex}. */
    public MerkleProof generateProof(List<byte[]> leafHashes, int leafIndex) {
        Objects.requireNonNull(leafHashes, "leafHashes must not be null");
        if (leafHashes.isEmpty()) {
            throw new IllegalArgumentException("Cannot generate proof for empty leaf list");
        }
        if (leafIndex < 0 || leafIndex >= leafHashes.size()) {
            throw new IndexOutOfBoundsException("leafIndex " + leafIndex + " out of bounds for " + leafHashes.size());
        }

        List<byte[]> current = hashLeaves(leafHashes);
        List<MerkleProof.Step> steps = new ArrayList<>();
        int idx = leafIndex;

        while (current.size() > 1) {
            if (idx % 2 == 0) {
                if (idx + 1 < current.size()) {
                    steps.add(new MerkleProof.Step(MerkleProof.Side.RIGHT, current.get(idx + 1)));
                }
            } else {
                steps.add(new MerkleProof.Step(MerkleProof.Side.LEFT, current.get(idx - 1)));
            }
            current = reduceLevel(current);
            idx /= 2;
        }

        return new MerkleProof(leafIndex, leafHashes.size(), leafHashes.get(leafIndex), current.getFirst(), steps);
    }

    /** Verifies a {@link MerkleProof} in constant time against its expected root. */
    public boolean verifyProof(MerkleProof proof) {
        Objects.requireNonNull(proof, "proof must not be null");
        byte[] acc = sha256(LEAF_PREFIX, proof.leafHash());
        for (MerkleProof.Step step : proof.steps()) {
            acc = switch (step.side()) {
                case LEFT -> sha256(NODE_PREFIX, step.siblingHash(), acc);
                case RIGHT -> sha256(NODE_PREFIX, acc, step.siblingHash());
            };
        }
        return MessageDigest.isEqual(acc, proof.expectedRoot());
    }

    private static List<byte[]> hashLeaves(List<byte[]> leafHashes) {
        List<byte[]> current = new ArrayList<>(leafHashes.size());
        for (byte[] leaf : leafHashes) {
            Objects.requireNonNull(leaf, "leaf hash must not be null");
            if (leaf.length != ContainerLimits.SHA256_BYTES) {
                throw new IllegalArgumentException("Expected 32-byte SHA-256 leaf hash");
            }
            current.add(sha256(LEAF_PREFIX, leaf));
        }
        return current;
    }

    private static List<byte[]> reduceLevel(List<byte[]> current) {
        List<byte[]> next = new ArrayList<>((current.size() + 1) / 2);
        for (int i = 0; i < current.size(); i += 2) {
            if (i + 1 < current.size()) {
                next.add(sha256(NODE_PREFIX, current.get(i), current.get(i + 1)));
            } else {
                next.add(current.get(i));
            }
        }
        return next;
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
