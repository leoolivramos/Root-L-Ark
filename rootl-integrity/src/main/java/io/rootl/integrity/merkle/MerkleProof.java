package io.rootl.integrity.merkle;

import io.rootl.core.domain.ContainerLimits;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Prova de inclusão que autentica o hash de uma folha específica em relação a uma raiz Merkle SHA-256.
 */
public record MerkleProof(
        int leafIndex,
        int totalLeaves,
        byte[] leafHash,
        byte[] expectedRoot,
        List<Step> steps
) {
    public enum Side {
        LEFT,
        RIGHT
    }

    public record Step(Side side, byte[] siblingHash) {
        public Step {
            Objects.requireNonNull(side, "side must not be null");
            Objects.requireNonNull(siblingHash, "siblingHash must not be null");
            if (siblingHash.length != ContainerLimits.SHA256_BYTES) {
                throw new IllegalArgumentException("Expected 32-byte SHA-256 sibling hash");
            }
            siblingHash = siblingHash.clone();
        }

        @Override
        public byte[] siblingHash() {
            return siblingHash.clone();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Step that)) return false;
            return side == that.side && Arrays.equals(siblingHash, that.siblingHash);
        }

        @Override
        public int hashCode() {
            return 31 * side.hashCode() + Arrays.hashCode(siblingHash);
        }
    }

    public MerkleProof {
        Objects.requireNonNull(leafHash, "leafHash must not be null");
        Objects.requireNonNull(expectedRoot, "expectedRoot must not be null");
        Objects.requireNonNull(steps, "steps must not be null");
        if (totalLeaves < 1) {
            throw new IllegalArgumentException("totalLeaves must be at least 1");
        }
        if (leafIndex < 0 || leafIndex >= totalLeaves) {
            throw new IndexOutOfBoundsException("leafIndex " + leafIndex + " out of bounds for " + totalLeaves);
        }
        if (leafHash.length != ContainerLimits.SHA256_BYTES) {
            throw new IllegalArgumentException("Expected 32-byte SHA-256 leaf hash");
        }
        if (expectedRoot.length != ContainerLimits.SHA256_BYTES) {
            throw new IllegalArgumentException("Expected 32-byte SHA-256 expectedRoot");
        }
        leafHash = leafHash.clone();
        expectedRoot = expectedRoot.clone();
        steps = List.copyOf(steps);
    }

    @Override
    public byte[] leafHash() {
        return leafHash.clone();
    }

    @Override
    public byte[] expectedRoot() {
        return expectedRoot.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof MerkleProof that)) return false;
        return leafIndex == that.leafIndex
                && totalLeaves == that.totalLeaves
                && Arrays.equals(leafHash, that.leafHash)
                && Arrays.equals(expectedRoot, that.expectedRoot)
                && steps.equals(that.steps);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(leafIndex, totalLeaves, steps);
        result = 31 * result + Arrays.hashCode(leafHash);
        result = 31 * result + Arrays.hashCode(expectedRoot);
        return result;
    }
}
