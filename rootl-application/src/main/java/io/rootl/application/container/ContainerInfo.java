package io.rootl.application.container;

import io.rootl.core.model.ContainerId;
import java.util.Arrays;
import java.util.Objects;

/**
 * Resumo de inspeção do contêiner, unindo metadados públicos do cabeçalho e rodapé
 * às estatísticas autenticadas do manifesto quando o cofre é aberto com senha.
 */
public record ContainerInfo(
        int formatMajor,
        int formatMinor,
        ContainerId containerId,
        int kdfMemoryKiB,
        int kdfIterations,
        int kdfParallelism,
        int chunkSizeBytes,
        long fileSizeBytes,
        int footerObjectCount,
        long manifestEncodedBytes,
        long objectRegionLength,
        AuthenticatedSummary authenticatedSummary
) {
    public ContainerInfo {
        Objects.requireNonNull(containerId, "containerId must not be null");
    }

    public record AuthenticatedSummary(
            long createdAtEpochMs,
            long updatedAtEpochMs,
            byte[] globalMerkleRoot,
            int objectCount,
            long totalOriginalSizeBytes,
            long totalStoredSizeBytes
    ) {
        public AuthenticatedSummary {
            Objects.requireNonNull(globalMerkleRoot, "globalMerkleRoot must not be null");
            globalMerkleRoot = globalMerkleRoot.clone();
        }

        @Override
        public byte[] globalMerkleRoot() {
            return globalMerkleRoot.clone();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof AuthenticatedSummary that)) return false;
            return createdAtEpochMs == that.createdAtEpochMs
                    && updatedAtEpochMs == that.updatedAtEpochMs
                    && objectCount == that.objectCount
                    && totalOriginalSizeBytes == that.totalOriginalSizeBytes
                    && totalStoredSizeBytes == that.totalStoredSizeBytes
                    && Arrays.equals(globalMerkleRoot, that.globalMerkleRoot);
        }

        @Override
        public int hashCode() {
            int result = Objects.hash(createdAtEpochMs, updatedAtEpochMs, objectCount,
                    totalOriginalSizeBytes, totalStoredSizeBytes);
            return 31 * result + Arrays.hashCode(globalMerkleRoot);
        }
    }
}
