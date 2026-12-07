package io.rootl.storage.reader;

import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.format.header.ContainerFooter;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.serializer.ContainerStreamCodec;
import io.rootl.format.serializer.ContainerStreamCodec.ContainerPrelude;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;

/**
 * Reads container preludes, validates structural footers, and opens seekable object streams
 * at exact offsets without scanning unrelated objects.
 */
public final class ContainerFileReader {
    private static final int IO_BUFFER_BYTES = 64 * 1024;

    private ContainerFileReader() {
    }

    public record OpenedContainerFile(
            ContainerPrelude prelude,
            ContainerFooter footer,
            long objectRegionStartOffset,
            long fileSizeBytes
    ) {
    }

    public static OpenedContainerFile openAndValidateStructure(Path containerPath) throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        try (FileChannel channel = FileChannel.open(containerPath, StandardOpenOption.READ)) {
            long fileSize = channel.size();
            long minSize = (long) FormatConstants.HEADER_BYTES
                    + FormatConstants.KEY_ENVELOPE_BYTES
                    + FormatConstants.FOOTER_BYTES;
            if (fileSize < minSize) {
                throw new InvalidFormatException("Container file smaller than minimum valid size");
            }

            InputStream preludeIn = new BufferedInputStream(Channels.newInputStream(channel), IO_BUFFER_BYTES);
            ContainerPrelude prelude = ContainerStreamCodec.readPrelude(preludeIn);

            long objectRegionStart = (long) FormatConstants.HEADER_BYTES
                    + FormatConstants.KEY_ENVELOPE_BYTES
                    + prelude.manifestEnvelope().totalEncodedBytes();
            long expectedFooterOffset = fileSize - FormatConstants.FOOTER_BYTES;
            if (expectedFooterOffset < objectRegionStart) {
                throw new InvalidFormatException("Truncated container: footer overlaps manifest");
            }

            ByteBuffer footerBuf = ByteBuffer.allocate(FormatConstants.FOOTER_BYTES);
            channel.position(expectedFooterOffset);
            while (footerBuf.hasRemaining()) {
                if (channel.read(footerBuf) == -1) {
                    throw new InvalidFormatException("Unexpected EOF reading container footer");
                }
            }
            ContainerFooter footer = ContainerFooter.fromBytes(footerBuf.array());

            long actualObjectRegionLength = expectedFooterOffset - objectRegionStart;
            ContainerStreamCodec.validateFooterMatchesPrelude(prelude, footer, actualObjectRegionLength);
            return new OpenedContainerFile(prelude, footer, objectRegionStart, fileSize);
        }
    }

    public static InputStream openObjectStreamAt(Path containerPath, long objectOffset) throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        if (objectOffset < 0 || objectOffset >= Files.size(containerPath)) {
            throw new InvalidFormatException("Object offset outside container bounds: " + objectOffset);
        }
        FileChannel channel = FileChannel.open(containerPath, StandardOpenOption.READ);
        try {
            channel.position(objectOffset);
            return new BufferedInputStream(Channels.newInputStream(channel), IO_BUFFER_BYTES);
        } catch (IOException | RuntimeException ex) {
            channel.close();
            throw ex;
        }
    }
}
