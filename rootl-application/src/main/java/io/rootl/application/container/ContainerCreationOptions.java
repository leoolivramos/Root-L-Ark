package io.rootl.application.container;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.SecurityLimitExceededException;

/** Options controlling KDF cost parameters, chunk size, and overwrite behavior on container creation. */
public record ContainerCreationOptions(
        int kdfMemoryKiB,
        int kdfIterations,
        int kdfParallelism,
        int chunkSizeBytes,
        boolean overwrite
) {
    public ContainerCreationOptions {
        if (kdfMemoryKiB < ContainerLimits.MIN_KDF_MEMORY_KIB || kdfMemoryKiB > ContainerLimits.MAX_KDF_MEMORY_KIB) {
            throw new SecurityLimitExceededException("kdfMemoryKiB outside allowed range: " + kdfMemoryKiB);
        }
        if (kdfIterations < ContainerLimits.MIN_KDF_ITERATIONS || kdfIterations > ContainerLimits.MAX_KDF_ITERATIONS) {
            throw new SecurityLimitExceededException("kdfIterations outside allowed range: " + kdfIterations);
        }
        if (kdfParallelism < ContainerLimits.MIN_KDF_PARALLELISM || kdfParallelism > ContainerLimits.MAX_KDF_PARALLELISM) {
            throw new SecurityLimitExceededException("kdfParallelism outside allowed range: " + kdfParallelism);
        }
        if (chunkSizeBytes < ContainerLimits.MIN_CHUNK_SIZE_BYTES || chunkSizeBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("chunkSizeBytes outside allowed range: " + chunkSizeBytes);
        }
    }

    public static ContainerCreationOptions defaults() {
        return new ContainerCreationOptions(
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                false
        );
    }
}
