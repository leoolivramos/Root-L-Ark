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
 * Lê o prelúdio do contêiner, valida o rodapé estrutural e abre fluxos posicionados diretamente
 * nos offsets exatos dos objetos, sem precisar varrer arquivos não relacionados.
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

    public static InputStream openBoundedStreamAt(Path containerPath, long offset, long length) throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        if (offset < 0 || length < 0) {
            throw new InvalidFormatException("Negative offset or length: " + offset + ", " + length);
        }
        long fileSize = Files.size(containerPath);
        if (offset > fileSize || length > fileSize - offset) {
            throw new InvalidFormatException(
                    "Bounded stream range [" + offset + ", +" + length + ") exceeds file size " + fileSize);
        }
        FileChannel channel = FileChannel.open(containerPath, StandardOpenOption.READ);
        try {
            channel.position(offset);
            InputStream bounded = new BoundedInputStream(
                    new BufferedInputStream(Channels.newInputStream(channel), IO_BUFFER_BYTES),
                    length
            );
            return bounded;
        } catch (IOException | RuntimeException ex) {
            channel.close();
            throw ex;
        }
    }

    private static final class BoundedInputStream extends InputStream {
        private final InputStream delegate;
        private long remaining;

        BoundedInputStream(InputStream delegate, long remaining) {
            this.delegate = delegate;
            this.remaining = remaining;
        }

        @Override
        public int read() throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int b = delegate.read();
            if (b != -1) {
                remaining--;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int maxRead = (int) Math.min(len, remaining);
            int n = delegate.read(b, off, maxRead);
            if (n > 0) {
                remaining -= n;
            }
            return n;
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }
    }
}
