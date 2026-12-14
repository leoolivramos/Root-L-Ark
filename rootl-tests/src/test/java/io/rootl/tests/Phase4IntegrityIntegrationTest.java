package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.format.header.FormatConstants;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class Phase4IntegrityIntegrationTest {
    @TempDir
    Path tempDir;

    @Test
    void verifiesContainerIntegrityAndPinpointsChunkTamperingOrTruncation() throws Exception {
        RootlVaultService service = new RootlVaultService();
        Path vault = tempDir.resolve("integrity.rootl");
        char[] password = "integrity-test-password".toCharArray();

        ContainerCreationOptions fastCreate = new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB, 1, 1, ContainerLimits.MIN_CHUNK_SIZE_BYTES, false);
        service.create(vault, password, fastCreate);

        Path inputDir = tempDir.resolve("inputs");
        Files.createDirectories(inputDir);
        Path textFile = inputDir.resolve("notes.txt");
        Files.writeString(textFile, "RootL Ark integrity check. ".repeat(200), StandardCharsets.UTF_8);

        Path multiChunkFile = inputDir.resolve("media.bin");
        byte[] randomData = new byte[150 * 1024]; // 3 chunks at 64 KiB
        new Random(42L).nextBytes(randomData);
        Files.write(multiChunkFile, randomData);

        Path emptyFile = inputDir.resolve("empty.dat");
        Files.write(emptyFile, new byte[0]);

        service.add(vault, password, List.of(textFile, multiChunkFile, emptyFile),
                new AddObjectsOptions(CompressionMode.AUTO, false, inputDir));

        VerificationReport fullReport = service.verify(vault, password, true);
        assertTrue(fullReport.valid());
        assertTrue(fullReport.globalMerkleValid());
        assertTrue(fullReport.layoutValid());
        assertEquals(3, fullReport.objectResults().size());

        VerificationReport merkleOnlyReport = service.verify(vault, password, false);
        assertTrue(merkleOnlyReport.valid());

        // Find media.bin offset and flip 1 byte inside chunk index 1 (second chunk)
        List<ObjectMetadata> entries = service.list(vault, password);
        ObjectMetadata mediaMeta = entries.stream()
                .filter(e -> e.relativePath().equals("media.bin"))
                .findFirst()
                .orElseThrow();

        byte[] raw = Files.readAllBytes(vault);
        int chunk0Bytes = 12 + 12 + ContainerLimits.MIN_CHUNK_SIZE_BYTES + ContainerLimits.GCM_TAG_BYTES;
        int chunk1CipherOffset = (int) mediaMeta.objectOffset() + chunk0Bytes + 24 + 5;
        raw[chunk1CipherOffset] ^= 0x40;

        Path tamperedChunkVault = tempDir.resolve("tampered-chunk.rootl");
        Files.write(tamperedChunkVault, raw);

        VerificationReport tamperedFull = service.verify(tamperedChunkVault, password, true);
        assertFalse(tamperedFull.valid());
        assertEquals(1, tamperedFull.failedObjects().size());
        assertEquals("media.bin", tamperedFull.failedObjects().getFirst().relativePath());
        assertEquals(1, tamperedFull.failedObjects().getFirst().failedChunkIndex());

        // Merkle-only mode also detects ciphertext tampering without decrypting
        VerificationReport tamperedMerkleOnly = service.verify(tamperedChunkVault, password, false);
        assertFalse(tamperedMerkleOnly.valid());
        assertEquals("media.bin", tamperedMerkleOnly.failedObjects().getFirst().relativePath());

        // Flip 1 byte in external header (e.g., salt) -> header AAD mismatch -> AuthenticationFailedException
        byte[] tamperedHeaderRaw = Files.readAllBytes(vault);
        tamperedHeaderRaw[FormatConstants.MAGIC.length + 24] ^= 0x01;
        Path tamperedHeaderVault = tempDir.resolve("tampered-header.rootl");
        Files.write(tamperedHeaderVault, tamperedHeaderRaw);
        assertThrows(AuthenticationFailedException.class,
                () -> service.verify(tamperedHeaderVault, password, true));

        // Truncate 5 bytes from end -> footer/structure validation fails
        byte[] originalRaw = Files.readAllBytes(vault);
        byte[] truncated = java.util.Arrays.copyOf(originalRaw, originalRaw.length - 5);
        Path truncatedVault = tempDir.resolve("truncated.rootl");
        Files.write(truncatedVault, truncated);
        assertThrows(InvalidFormatException.class,
                () -> service.verify(truncatedVault, password, true));

        ContainerCryptoSupport.wipe(password);
    }
}
