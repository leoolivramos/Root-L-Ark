package io.rootl.crypto.kdf;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.SecurityLimitExceededException;

/** Parâmetros validados do KDF Argon2id, limitados para evitar ataques de exaustão de recursos. */
public record Argon2Params(int memoryKiB, int iterations, int parallelism) {
    public Argon2Params {
        if (memoryKiB < ContainerLimits.MIN_KDF_MEMORY_KIB || memoryKiB > ContainerLimits.MAX_KDF_MEMORY_KIB) {
            throw new SecurityLimitExceededException("Argon2id memoryKiB out of allowed bounds: " + memoryKiB);
        }
        if (iterations < ContainerLimits.MIN_KDF_ITERATIONS || iterations > ContainerLimits.MAX_KDF_ITERATIONS) {
            throw new SecurityLimitExceededException("Argon2id iterations out of allowed bounds: " + iterations);
        }
        if (parallelism < ContainerLimits.MIN_KDF_PARALLELISM || parallelism > ContainerLimits.MAX_KDF_PARALLELISM) {
            throw new SecurityLimitExceededException("Argon2id parallelism out of allowed bounds: " + parallelism);
        }
    }

    public static Argon2Params defaults() {
        return new Argon2Params(
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM
        );
    }
}
