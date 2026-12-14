package io.rootl.application.container;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.SecurityLimitExceededException;

/** Parâmetros Argon2id opcionais para ajustar o custo durante a troca da senha-mestra. */
public record PasswordChangeOptions(
        Integer kdfMemoryKiB,
        Integer kdfIterations,
        Integer kdfParallelism
) {
    public PasswordChangeOptions {
        if (kdfMemoryKiB != null && (kdfMemoryKiB < ContainerLimits.MIN_KDF_MEMORY_KIB
                || kdfMemoryKiB > ContainerLimits.MAX_KDF_MEMORY_KIB)) {
            throw new SecurityLimitExceededException("kdfMemoryKiB outside allowed range: " + kdfMemoryKiB);
        }
        if (kdfIterations != null && (kdfIterations < ContainerLimits.MIN_KDF_ITERATIONS
                || kdfIterations > ContainerLimits.MAX_KDF_ITERATIONS)) {
            throw new SecurityLimitExceededException("kdfIterations outside allowed range: " + kdfIterations);
        }
        if (kdfParallelism != null && (kdfParallelism < ContainerLimits.MIN_KDF_PARALLELISM
                || kdfParallelism > ContainerLimits.MAX_KDF_PARALLELISM)) {
            throw new SecurityLimitExceededException("kdfParallelism outside allowed range: " + kdfParallelism);
        }
    }

    public static PasswordChangeOptions keepExisting() {
        return new PasswordChangeOptions(null, null, null);
    }
}
