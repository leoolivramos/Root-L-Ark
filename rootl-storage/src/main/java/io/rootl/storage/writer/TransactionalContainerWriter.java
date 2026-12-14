package io.rootl.storage.writer;

import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.format.serializer.ContainerStreamCodec;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Objects;

/**
 * Grava ou substitui um contêiner `.rootl` de forma atômica usando arquivo temporário no mesmo diretório
 * e `fsync` antes do commit, garantindo que falhas de escrita nunca corrompam o cofre original.
 */
public final class TransactionalContainerWriter {
    private static final int IO_BUFFER_BYTES = 64 * 1024;

    private TransactionalContainerWriter() {
    }

    public static void writeAtomically(
            Path targetPath,
            ContainerHeader header,
            KeyEnvelope keyEnvelope,
            ManifestEnvelope manifestEnvelope,
            InputStream objectRegionStream,
            long objectRegionLength,
            int objectCount
    ) throws IOException {
        Objects.requireNonNull(targetPath, "targetPath must not be null");
        Path normalizedTarget = targetPath.toAbsolutePath().normalize();
        Path parentDir = normalizedTarget.getParent();
        if (parentDir == null) {
            throw new IllegalArgumentException("targetPath must have a parent directory");
        }
        Files.createDirectories(parentDir);

        Path tempFile = Files.createTempFile(parentDir, ".rootl-tx-", ".part");
        boolean committed = false;
        try {
            try (FileChannel channel = FileChannel.open(
                    tempFile,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING);
                 OutputStream out = new BufferedOutputStream(Channels.newOutputStream(channel), IO_BUFFER_BYTES)) {

                ContainerStreamCodec.writeContainer(
                        out,
                        header,
                        keyEnvelope,
                        manifestEnvelope,
                        objectRegionStream,
                        objectRegionLength,
                        objectCount
                );
                out.flush();
                channel.force(true);
            }

            long expectedSize = (long) FormatConstants.HEADER_BYTES
                    + FormatConstants.KEY_ENVELOPE_BYTES
                    + manifestEnvelope.totalEncodedBytes()
                    + objectRegionLength
                    + FormatConstants.FOOTER_BYTES;
            long actualSize = Files.size(tempFile);
            if (actualSize != expectedSize) {
                throw new InvalidFormatException(
                        "Written container size mismatch: expected " + expectedSize + ", got " + actualSize);
            }

            moveAtomically(tempFile, normalizedTarget);
            committed = true;
        } finally {
            if (!committed) {
                Files.deleteIfExists(tempFile);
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
