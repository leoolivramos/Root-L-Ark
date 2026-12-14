package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.exceptions.CorruptedContainerException;
import io.rootl.core.exceptions.ObjectNotFoundException;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.crypto.encryption.ChunkAad;
import io.rootl.crypto.keymanagement.KeyContext;
import io.rootl.format.header.ContainerHeader;
import io.rootl.integrity.hash.ChunkLeafDigest;
import io.rootl.storage.chunk.ObjectChunkReader;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.transaction.SafePathResolver;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Use case for selectively extracting one object or all objects from a .rootl container,
 * enforcing path-traversal protection and cryptographic/Merkle verification before committing files to disk.
 */
public final class ExtractObjectsUseCase {
    private static final int IO_BUFFER_BYTES = 64 * 1024;

    private final ContainerCryptoSupport support;

    public ExtractObjectsUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public Path extractOne(
            Path containerPath,
            char[] password,
            String objectRelativePath,
            Path destination
    ) throws IOException {
        String normalizedTarget = SafePathResolver.validateAndNormalizeRelativePath(objectRelativePath);

        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            ObjectMetadata entry = vault.manifest().entries().stream()
                    .filter(e -> e.relativePath().equals(normalizedTarget))
                    .findFirst()
                    .orElseThrow(() -> new ObjectNotFoundException(
                            "Object not found in container: " + normalizedTarget));

            Path outputPath = resolveSingleOutputPath(destination, entry.relativePath());
            extractEntryToPath(containerPath, vault.file().prelude().header(), vault.keyContext(), entry, outputPath);
            return outputPath;
        }
    }

    public int extractAll(Path containerPath, char[] password, Path destinationDir) throws IOException {
        Objects.requireNonNull(destinationDir, "destinationDir must not be null");
        Path normalizedRoot = destinationDir.toAbsolutePath().normalize();
        Files.createDirectories(normalizedRoot);

        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            ContainerHeader header = vault.file().prelude().header();
            for (ObjectMetadata entry : vault.manifest().entries()) {
                Path target = SafePathResolver.resolveExtractionTarget(normalizedRoot, entry.relativePath());
                extractEntryToPath(containerPath, header, vault.keyContext(), entry, target);
            }
            return vault.manifest().entries().size();
        }
    }

    private Path resolveSingleOutputPath(Path destination, String normalizedRelativePath) {
        if (destination == null) {
            return SafePathResolver.resolveExtractionTarget(Path.of(".").toAbsolutePath().normalize(),
                    normalizedRelativePath);
        }
        Path normalizedDest = destination.toAbsolutePath().normalize();
        if (Files.isDirectory(normalizedDest)) {
            return SafePathResolver.resolveExtractionTarget(normalizedDest, normalizedRelativePath);
        }
        return normalizedDest;
    }

    private void extractEntryToPath(
            Path containerPath,
            ContainerHeader header,
            KeyContext keyContext,
            ObjectMetadata entry,
            Path targetPath
    ) throws IOException {
        Path parent = targetPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        Path tempOut = Files.createTempFile(parent != null ? parent : Path.of("."), ".rootl-extract-", ".part");
        boolean committed = false;
        byte[] objectKey = keyContext.deriveObjectSubkey(entry.objectId());
        try {
            List<byte[]> leafDigests = new ArrayList<>(entry.chunkCount());
            try (InputStream objIn = ContainerFileReader.openObjectStreamAt(containerPath, entry.objectOffset());
                 OutputStream fileOut = new BufferedOutputStream(Files.newOutputStream(tempOut), IO_BUFFER_BYTES)) {
                ObjectChunkReader.readObject(
                        objIn,
                        fileOut,
                        header.chunkSizeBytes(),
                        entry.compression(),
                        entry.chunkCount(),
                        entry.originalSize(),
                        (idx, nonce, ctWithTag, plainLen) -> {
                            byte[] aad = ChunkAad.build(
                                    header.formatMajor(),
                                    header.formatMinor(),
                                    header.containerId(),
                                    entry.objectId(),
                                    idx,
                                    plainLen,
                                    entry.compression()
                            );
                            return support.cipher().decrypt(objectKey, nonce, ctWithTag, aad);
                        },
                        frame -> leafDigests.add(ChunkLeafDigest.forChunk(
                                entry.objectId(), frame.chunkIndex(), frame.ciphertext(), frame.authTag()))
                );
            }

            byte[] computedRoot = entry.chunkCount() == 0
                    ? ChunkLeafDigest.forEmptyObject(entry.objectId())
                    : support.merkle().computeRoot(leafDigests);
            if (!MessageDigest.isEqual(computedRoot, entry.objectMerkleRoot())) {
                throw new CorruptedContainerException(
                        "Object Merkle root mismatch during extraction: " + entry.relativePath());
            }

            moveAtomically(tempOut, targetPath);
            committed = true;

            if (entry.modifiedAtEpochMs() > 0) {
                Files.setLastModifiedTime(targetPath, FileTime.fromMillis(entry.modifiedAtEpochMs()));
            }
        } finally {
            ContainerCryptoSupport.wipe(objectKey);
            if (!committed) {
                Files.deleteIfExists(tempOut);
            }
        }
    }

    private static void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
