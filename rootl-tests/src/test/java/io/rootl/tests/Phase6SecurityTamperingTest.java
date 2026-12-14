package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.ObjectNotFoundException;
import io.rootl.core.exceptions.RootlException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.format.header.ContainerFooter;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ContainerManifest;
import io.rootl.format.manifest.ManifestCodec;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.format.parser.ChunkFrame;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.transaction.SafePathResolver;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Mandatory security and tampering matrix validation (Phase 6):
 * wrong password, GCM tag flips, chunk modification, chunk removal, chunk reordering,
 * cross-object chunk transplant, malformed/DoS headers, path traversal, and atomic rollback.
 */
class Phase6SecurityTamperingTest {
    @TempDir
    Path tempDir;

    @Test
    void enforcesFullTamperingMatrixAcrossChunksTagsHeadersAndTransactions() throws Exception {
        RootlVaultService service = new RootlVaultService();
        Path vault = tempDir.resolve("matrix.rootl");
        char[] password = "phase6-strong-password".toCharArray();
        char[] wrongPassword = "wrong-password-attempt".toCharArray();

        int chunkSize = ContainerLimits.MIN_CHUNK_SIZE_BYTES; // 64 KiB
        service.create(vault, password, new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB, 1, 1, chunkSize, false));

        Path inputs = tempDir.resolve("inputs");
        Files.createDirectories(inputs);

        // Object A: 150 KiB random -> 3 chunks (64 KiB, 64 KiB, 22 KiB)
        byte[] bytesA = new byte[150 * 1024];
        new Random(101L).nextBytes(bytesA);
        Path fileA = inputs.resolve("alpha.bin");
        Files.write(fileA, bytesA);

        // Object B: 70 KiB random -> 2 chunks (64 KiB, 6 KiB)
        byte[] bytesB = new byte[70 * 1024];
        new Random(202L).nextBytes(bytesB);
        Path fileB = inputs.resolve("beta.bin");
        Files.write(fileB, bytesB);

        service.add(vault, password, List.of(fileA, fileB),
                new AddObjectsOptions(CompressionMode.NONE, false, inputs));

        byte[] cleanVaultBytes = Files.readAllBytes(vault);
        List<ObjectMetadata> entries = service.list(vault, password);
        ObjectMetadata metaA = entries.stream().filter(e -> e.relativePath().equals("alpha.bin")).findFirst().orElseThrow();
        ObjectMetadata metaB = entries.stream().filter(e -> e.relativePath().equals("beta.bin")).findFirst().orElseThrow();

        // 1. Wrong password rejected
        assertThrows(AuthenticationFailedException.class, () -> service.open(vault, wrongPassword));

        // 2. Tampered GCM tag in KeyEnvelope
        byte[] badKeyTag = cleanVaultBytes.clone();
        badKeyTag[FormatConstants.HEADER_BYTES + FormatConstants.KEY_ENVELOPE_BYTES - 1] ^= 0x01;
        Path badKeyTagPath = tempDir.resolve("bad-key-tag.rootl");
        Files.write(badKeyTagPath, badKeyTag);
        assertThrows(AuthenticationFailedException.class, () -> service.open(badKeyTagPath, password));

        // 3. Tampered ManifestEnvelope ciphertext / tag
        ContainerFileReader.OpenedContainerFile opened = ContainerFileReader.openAndValidateStructure(vault);
        byte[] badManifest = cleanVaultBytes.clone();
        int manifestTagPos = FormatConstants.HEADER_BYTES + FormatConstants.KEY_ENVELOPE_BYTES
                + opened.prelude().manifestEnvelope().totalEncodedBytes() - 1;
        badManifest[manifestTagPos] ^= 0x01;
        Path badManifestPath = tempDir.resolve("bad-manifest.rootl");
        Files.write(badManifestPath, badManifest);
        assertThrows(AuthenticationFailedException.class, () -> service.open(badManifestPath, password));

        // 4. Reordered chunks within Object A (swap chunk 0 and chunk 1)
        int fullChunkEncoded = ChunkFrame.HEADER_BYTES + chunkSize + ContainerLimits.GCM_TAG_BYTES;
        byte[] reordered = cleanVaultBytes.clone();
        int aChunk0 = (int) metaA.objectOffset();
        int aChunk1 = aChunk0 + fullChunkEncoded;
        byte[] chunk0Copy = Arrays.copyOfRange(reordered, aChunk0, aChunk0 + fullChunkEncoded);
        System.arraycopy(reordered, aChunk1, reordered, aChunk0, fullChunkEncoded);
        System.arraycopy(chunk0Copy, 0, reordered, aChunk1, fullChunkEncoded);
        Path reorderedPath = tempDir.resolve("reordered-chunks.rootl");
        Files.write(reorderedPath, reordered);

        VerificationReport reorderedReport = service.verify(reorderedPath, password, true);
        assertFalse(reorderedReport.valid());
        assertThrows(RootlException.class,
                () -> service.extract(reorderedPath, password, "alpha.bin", tempDir.resolve("out-reordered.bin")));

        // 5. Cross-object chunk transplant (copy chunk 0 from Object A into Object B chunk 0)
        byte[] transplanted = cleanVaultBytes.clone();
        System.arraycopy(cleanVaultBytes, aChunk0, transplanted, (int) metaB.objectOffset(), fullChunkEncoded);
        Path transplantedPath = tempDir.resolve("transplanted-chunk.rootl");
        Files.write(transplantedPath, transplanted);

        VerificationReport transplantReport = service.verify(transplantedPath, password, true);
        assertFalse(transplantReport.valid());
        assertThrows(AuthenticationFailedException.class,
                () -> service.extract(transplantedPath, password, "beta.bin", tempDir.resolve("out-transplant.bin")));

        // 6. Surgical chunk removal (remove chunk 1 of Object A and update footer objectRegionLength)
        byte[] removedChunk = new byte[cleanVaultBytes.length - fullChunkEncoded];
        System.arraycopy(cleanVaultBytes, 0, removedChunk, 0, aChunk1);
        System.arraycopy(cleanVaultBytes, aChunk1 + fullChunkEncoded, removedChunk, aChunk1,
                cleanVaultBytes.length - (aChunk1 + fullChunkEncoded));
        ContainerFooter oldFooter = opened.footer();
        ContainerFooter adjustedFooter = new ContainerFooter(
                oldFooter.formatMajor(), oldFooter.formatMinor(), oldFooter.objectCount(),
                oldFooter.manifestOffset(), oldFooter.manifestLength(),
                oldFooter.objectRegionLength() - fullChunkEncoded);
        System.arraycopy(adjustedFooter.toBytes(), 0, removedChunk,
                removedChunk.length - FormatConstants.FOOTER_BYTES, FormatConstants.FOOTER_BYTES);
        Path removedChunkPath = tempDir.resolve("removed-chunk.rootl");
        Files.write(removedChunkPath, removedChunk);

        VerificationReport removedReport = service.verify(removedChunkPath, password, true);
        assertFalse(removedReport.valid());

        // 7. Path traversal rejection on extraction
        for (String malicious : List.of("../secret.txt", "/etc/passwd", "a/../../b", "C:\\win.ini", "bad\0name")) {
            assertThrows(SecurityLimitExceededException.class,
                    () -> SafePathResolver.resolveExtractionTarget(tempDir.resolve("extract-root"), malicious));
        }

        // 8. Write failure during mutation preserves original container byte-for-byte
        assertThrows(ObjectNotFoundException.class,
                () -> service.remove(vault, password, List.of("does-not-exist.txt")));
        assertArrayEquals(cleanVaultBytes, Files.readAllBytes(vault));

        assertThrows(IOException.class, () -> TransactionalContainerWriter.writeAtomically(
                vault,
                opened.prelude().header(),
                opened.prelude().keyEnvelope(),
                opened.prelude().manifestEnvelope(),
                new InputStream() {
                    @Override
                    public int read() throws IOException {
                        throw new IOException("Simulated disk read error mid-transaction");
                    }
                },
                1024L,
                opened.footer().objectCount()
        ));
        assertArrayEquals(cleanVaultBytes, Files.readAllBytes(vault));
    }

    @Test
    void rejectsDosParametersBeforeKdfOrMemoryAllocation() {
        byte[] rawHeader = new ContainerHeader(
                1, 0, 0, FormatConstants.KDF_ARGON2ID, FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB, 3, 1, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                new byte[16], ContainerId.random()).toBytes();

        // Excessive KDF memory (2 GiB > 1 GiB limit)
        byte[] dosMemory = rawHeader.clone();
        ByteBuffer.wrap(dosMemory).order(ByteOrder.BIG_ENDIAN).putInt(0x10, 2 * 1024 * 1024);
        assertThrows(SecurityLimitExceededException.class, () -> ContainerHeader.fromBytes(dosMemory));

        // Excessive KDF iterations (999 > 64)
        byte[] dosIter = rawHeader.clone();
        ByteBuffer.wrap(dosIter).order(ByteOrder.BIG_ENDIAN).putInt(0x14, 999);
        assertThrows(SecurityLimitExceededException.class, () -> ContainerHeader.fromBytes(dosIter));

        // Excessive chunk size (128 MiB > 16 MiB)
        byte[] dosChunk = rawHeader.clone();
        ByteBuffer.wrap(dosChunk).order(ByteOrder.BIG_ENDIAN).putInt(0x1C, 128 * 1024 * 1024);
        assertThrows(SecurityLimitExceededException.class, () -> ContainerHeader.fromBytes(dosChunk));

        // Oversized manifest object count (> 1_000_000)
        byte[] manifestPayload = new byte[8 + 8 + 32 + 4];
        ByteBuffer.wrap(manifestPayload).order(ByteOrder.BIG_ENDIAN).putInt(8 + 8 + 32, 2_000_000);
        assertThrows(SecurityLimitExceededException.class, () -> ManifestCodec.deserialize(manifestPayload));
    }
}
