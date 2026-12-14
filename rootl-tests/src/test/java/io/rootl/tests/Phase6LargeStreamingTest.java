package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ObjectMetadata;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Validates multi-megabyte streaming at the default 4 MiB chunk size, verifying
 * multi-chunk splits, password rotation without object re-encryption, and byte-exact extraction.
 */
class Phase6LargeStreamingTest {
    @TempDir
    Path tempDir;

    @Test
    void streamsMultiChunkDefault4MiBContainerAndVerifiesSha256Identity() throws Exception {
        RootlVaultService service = new RootlVaultService();
        Path vault = tempDir.resolve("large-stream.rootl");
        char[] password = "large-streaming-password".toCharArray();

        // Use default 4 MiB chunk size with fast test KDF memory/iterations
        service.create(vault, password, new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB, 1, 1, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES, false));

        // Generate 13 MiB synthetic media file -> 4 chunks (4 + 4 + 4 + 1 MiB)
        Path sourceDir = tempDir.resolve("media-src");
        Files.createDirectories(sourceDir);
        Path largeFile = sourceDir.resolve("clip-13mib.bin");

        MessageDigest srcDigest = MessageDigest.getInstance("SHA-256");
        Random rng = new Random(998877L);
        byte[] block = new byte[1024 * 1024];
        try (OutputStream out = Files.newOutputStream(largeFile)) {
            for (int mb = 0; mb < 13; mb++) {
                rng.nextBytes(block);
                out.write(block);
                srcDigest.update(block);
            }
        }
        byte[] expectedSha256 = srcDigest.digest();

        service.add(vault, password, List.of(largeFile),
                new AddObjectsOptions(CompressionMode.NONE, false, sourceDir));

        List<ObjectMetadata> entries = service.list(vault, password);
        assertEquals(1, entries.size());
        assertEquals(4, entries.getFirst().chunkCount());
        assertEquals(13L * 1024 * 1024, entries.getFirst().originalSize());

        VerificationReport report = service.verify(vault, password, true);
        assertTrue(report.valid());

        // Rotate password -> streams 13 MiB object region without re-encrypting chunks
        char[] rotatedPw = "rotated-large-password".toCharArray();
        service.changePassword(vault, password, rotatedPw, PasswordChangeOptions.keepExisting());
        assertTrue(service.verify(vault, rotatedPw, true).valid());

        Path extracted = tempDir.resolve("extracted-clip.bin");
        service.extract(vault, rotatedPw, "clip-13mib.bin", extracted);

        byte[] actualSha256 = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(extracted));
        assertArrayEquals(expectedSha256, actualSha256);
    }
}
