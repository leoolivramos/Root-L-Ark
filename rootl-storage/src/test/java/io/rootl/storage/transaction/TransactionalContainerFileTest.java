package io.rootl.storage.transaction;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.ContainerId;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TransactionalContainerFileTest {
    @TempDir
    Path tempDir;

    @Test
    void writesAtomicallyAndPreservesOriginalOnFailure() throws Exception {
        Path vault = tempDir.resolve("cofre.rootl");
        ContainerHeader header = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                new byte[16],
                ContainerId.random()
        );
        KeyEnvelope envelope = new KeyEnvelope(1, new byte[12], new byte[32], new byte[16]);
        ManifestEnvelope manifest = new ManifestEnvelope(1, 0, new byte[12], new byte[40], new byte[16]);
        byte[] regionBytes = "object-region-payload".getBytes(StandardCharsets.UTF_8);

        TransactionalContainerWriter.writeAtomically(
                vault,
                header,
                envelope,
                manifest,
                new ByteArrayInputStream(regionBytes),
                regionBytes.length,
                1
        );
        byte[] originalSnapshot = Files.readAllBytes(vault);

        ContainerFileReader.OpenedContainerFile opened = ContainerFileReader.openAndValidateStructure(vault);
        assertEquals(1, opened.footer().objectCount());
        assertEquals(regionBytes.length, opened.footer().objectRegionLength());

        try (InputStream selective = ContainerFileReader.openObjectStreamAt(vault, opened.objectRegionStartOffset())) {
            assertArrayEquals(regionBytes, selective.readNBytes(regionBytes.length));
        }

        // Simulate IOException mid-write during an update -> original vault must remain byte-for-byte intact
        InputStream failingStream = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("Simulated disk error");
            }
        };
        assertThrows(IOException.class, () -> TransactionalContainerWriter.writeAtomically(
                vault, header, envelope, manifest, failingStream, 1024L, 2));
        assertArrayEquals(originalSnapshot, Files.readAllBytes(vault));

        // Verify no leftover temp files exist in directory
        try (var list = Files.list(tempDir)) {
            List<Path> entries = list.toList();
            assertEquals(List.of(vault), entries);
        }
    }

    @Test
    void stagingAreaCleansUpAutomaticallyAndRejectsTruncatedFooter() throws Exception {
        Path stagingTestDir = tempDir.resolve("stage");
        try (StagingArea staging = StagingArea.create(stagingTestDir)) {
            try (var out = staging.openWriteStream()) {
                out.write(new byte[] {1, 2, 3, 4});
            }
            assertEquals(4L, staging.sizeBytes());
            try (var in = staging.openReadStream()) {
                assertArrayEquals(new byte[] {1, 2, 3, 4}, in.readAllBytes());
            }
        }
        try (var list = Files.list(stagingTestDir)) {
            assertEquals(0L, list.count());
        }

        Path badFile = tempDir.resolve("bad.rootl");
        Files.write(badFile, new byte[64]);
        assertThrows(InvalidFormatException.class, () -> ContainerFileReader.openAndValidateStructure(badFile));
    }
}
