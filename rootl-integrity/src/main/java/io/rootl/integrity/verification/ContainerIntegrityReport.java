package io.rootl.integrity.verification;

import java.util.List;
import java.util.Objects;

/**
 * Relatório consolidado da verificação do contêiner, cobrindo layout físico, raiz global de Merkle e pareceres por objeto.
 */
public record ContainerIntegrityReport(
        boolean valid,
        boolean globalMerkleValid,
        boolean layoutValid,
        List<ObjectIntegrityVerdict> objectVerdicts,
        List<String> layoutErrors
) {
    public ContainerIntegrityReport {
        Objects.requireNonNull(objectVerdicts, "objectVerdicts must not be null");
        Objects.requireNonNull(layoutErrors, "layoutErrors must not be null");
        objectVerdicts = List.copyOf(objectVerdicts);
        layoutErrors = List.copyOf(layoutErrors);
    }

    public List<ObjectIntegrityVerdict> failedObjects() {
        return objectVerdicts.stream().filter(v -> !v.valid()).toList();
    }
}
