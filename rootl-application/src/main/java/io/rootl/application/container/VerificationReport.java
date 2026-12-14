package io.rootl.application.container;

import io.rootl.integrity.verification.ContainerIntegrityReport;
import io.rootl.integrity.verification.ObjectIntegrityVerdict;
import java.util.List;
import java.util.Objects;

/**
 * Application-level container verification report exposed to adapters such as {@code rootl-cli}.
 */
public record VerificationReport(
        boolean valid,
        boolean globalMerkleValid,
        boolean layoutValid,
        List<ObjectResult> objectResults,
        List<String> layoutErrors
) {
    public record ObjectResult(
            String relativePath,
            boolean valid,
            int chunksVerified,
            int expectedChunks,
            Integer failedChunkIndex,
            String failureReason
    ) {
    }

    public VerificationReport {
        Objects.requireNonNull(objectResults, "objectResults must not be null");
        Objects.requireNonNull(layoutErrors, "layoutErrors must not be null");
        objectResults = List.copyOf(objectResults);
        layoutErrors = List.copyOf(layoutErrors);
    }

    public List<ObjectResult> failedObjects() {
        return objectResults.stream().filter(r -> !r.valid()).toList();
    }

    public static VerificationReport fromIntegrityReport(ContainerIntegrityReport report) {
        List<ObjectResult> items = report.objectVerdicts().stream()
                .map(VerificationReport::toObjectResult)
                .toList();
        return new VerificationReport(
                report.valid(),
                report.globalMerkleValid(),
                report.layoutValid(),
                items,
                report.layoutErrors()
        );
    }

    private static ObjectResult toObjectResult(ObjectIntegrityVerdict v) {
        return new ObjectResult(
                v.relativePath(),
                v.valid(),
                v.chunksVerified(),
                v.expectedChunks(),
                v.failedChunkIndex(),
                v.failureReason()
        );
    }
}
