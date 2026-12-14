package io.rootl.format.manifest;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Catálogo descriptografado do manifesto, reunindo timestamps do cofre, raiz global de Merkle e entradas de objetos. */
public record ContainerManifest(
        long containerCreatedAtEpochMs,
        long containerUpdatedAtEpochMs,
        byte[] globalMerkleRoot,
        List<ObjectMetadata> entries
) {
    public ContainerManifest {
        Objects.requireNonNull(globalMerkleRoot, "globalMerkleRoot must not be null");
        Objects.requireNonNull(entries, "entries must not be null");
        if (globalMerkleRoot.length != ContainerLimits.SHA256_BYTES) {
            throw new InvalidFormatException("globalMerkleRoot must be 32 bytes");
        }
        if (entries.size() > ContainerLimits.MAX_OBJECT_COUNT) {
            throw new SecurityLimitExceededException("Object count exceeds limit: " + entries.size());
        }

        Set<ObjectId> seenIds = HashSet.newHashSet(entries.size());
        Set<String> seenPaths = HashSet.newHashSet(entries.size());
        for (ObjectMetadata entry : entries) {
            Objects.requireNonNull(entry, "manifest entry must not be null");
            if (!seenIds.add(entry.objectId())) {
                throw new InvalidFormatException("Duplicate objectId in manifest: " + entry.objectId().value());
            }
            if (!seenPaths.add(entry.relativePath())) {
                throw new InvalidFormatException("Duplicate relativePath in manifest: " + entry.relativePath());
            }
        }

        globalMerkleRoot = globalMerkleRoot.clone();
        entries = List.copyOf(entries);
    }

    @Override
    public byte[] globalMerkleRoot() {
        return globalMerkleRoot.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ContainerManifest that)) return false;
        return containerCreatedAtEpochMs == that.containerCreatedAtEpochMs
                && containerUpdatedAtEpochMs == that.containerUpdatedAtEpochMs
                && Arrays.equals(globalMerkleRoot, that.globalMerkleRoot)
                && entries.equals(that.entries);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(containerCreatedAtEpochMs, containerUpdatedAtEpochMs, entries);
        return 31 * result + Arrays.hashCode(globalMerkleRoot);
    }
}
