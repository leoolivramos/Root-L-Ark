package io.rootl.storage.transaction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class SafePathResolverTest {
    @Test
    void resolvesNormalRelativePathInsideDestination() {
        Path root = Path.of("/tmp/rootl-extract").toAbsolutePath().normalize();
        Path resolved = SafePathResolver.resolveExtractionTarget(root, "documentos/relatorio.pdf");
        assertEquals(root.resolve("documentos/relatorio.pdf"), resolved);
    }

    @Test
    void blocksPathTraversalAttempts() {
        Path root = Path.of("/tmp/rootl-extract");
        assertThrows(SecurityLimitExceededException.class,
                () -> SafePathResolver.resolveExtractionTarget(root, "../etc/passwd"));
        assertThrows(SecurityLimitExceededException.class,
                () -> SafePathResolver.resolveExtractionTarget(root, "/etc/passwd"));
        assertThrows(SecurityLimitExceededException.class,
                () -> SafePathResolver.resolveExtractionTarget(root, "docs/../../secret.txt"));
        assertThrows(SecurityLimitExceededException.class,
                () -> SafePathResolver.resolveExtractionTarget(root, "C:\\Windows\\System32\\cmd.exe"));
    }
}
