package io.rootl.format.serializer;

import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.format.header.ContainerFooter;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestEnvelope;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Leitor e escritor orientado a fluxo para o layout completo do contêiner `.rootl` v1,
 * desacoplado de APIs de sistema de arquivos e de implementações criptográficas.
 */
public final class ContainerStreamCodec {
    private static final int COPY_BUFFER_BYTES = 64 * 1024;

    private ContainerStreamCodec() {
    }

    public record ContainerPrelude(
            ContainerHeader header,
            KeyEnvelope keyEnvelope,
            ManifestEnvelope manifestEnvelope
    ) {
        public ContainerPrelude {
            Objects.requireNonNull(header, "header must not be null");
            Objects.requireNonNull(keyEnvelope, "keyEnvelope must not be null");
            Objects.requireNonNull(manifestEnvelope, "manifestEnvelope must not be null");
        }
    }

    public record EmptyContainer(
            ContainerHeader header,
            KeyEnvelope keyEnvelope,
            ManifestEnvelope manifestEnvelope,
            ContainerFooter footer
    ) {
    }

    public static void writeContainer(
            OutputStream out,
            ContainerHeader header,
            KeyEnvelope keyEnvelope,
            ManifestEnvelope manifestEnvelope,
            InputStream objectRegionStream,
            long objectRegionLength,
            int objectCount
    ) throws IOException {
        Objects.requireNonNull(out, "out must not be null");
        Objects.requireNonNull(header, "header must not be null");
        Objects.requireNonNull(keyEnvelope, "keyEnvelope must not be null");
        Objects.requireNonNull(manifestEnvelope, "manifestEnvelope must not be null");
        Objects.requireNonNull(objectRegionStream, "objectRegionStream must not be null");
        if (objectRegionLength < 0) {
            throw new IllegalArgumentException("objectRegionLength must be non-negative");
        }

        out.write(header.toBytes());
        out.write(keyEnvelope.toBytes());
        manifestEnvelope.writeTo(out);

        long copied = copyExact(objectRegionStream, out, objectRegionLength);
        if (copied != objectRegionLength) {
            throw new InvalidFormatException(
                    "Object region length mismatch: expected " + objectRegionLength + ", copied " + copied);
        }

        ContainerFooter footer = new ContainerFooter(
                header.formatMajor(),
                header.formatMinor(),
                objectCount,
                ContainerFooter.EXPECTED_MANIFEST_OFFSET,
                manifestEnvelope.totalEncodedBytes(),
                objectRegionLength
        );
        out.write(footer.toBytes());
    }

    public static ContainerPrelude readPrelude(InputStream in) throws IOException {
        Objects.requireNonNull(in, "in must not be null");
        byte[] headerBytes = in.readNBytes(FormatConstants.HEADER_BYTES);
        if (headerBytes.length < FormatConstants.HEADER_BYTES) {
            throw new InvalidFormatException("Truncated container header");
        }
        ContainerHeader header = ContainerHeader.fromBytes(headerBytes);

        byte[] envelopeBytes = in.readNBytes(FormatConstants.KEY_ENVELOPE_BYTES);
        if (envelopeBytes.length < FormatConstants.KEY_ENVELOPE_BYTES) {
            throw new InvalidFormatException("Truncated key envelope");
        }
        KeyEnvelope envelope = KeyEnvelope.fromBytes(envelopeBytes);
        ManifestEnvelope manifest = ManifestEnvelope.readFrom(in);
        return new ContainerPrelude(header, envelope, manifest);
    }

    public static EmptyContainer readEmptyContainer(InputStream in) throws IOException {
        ContainerPrelude prelude = readPrelude(in);
        byte[] footerBytes = in.readNBytes(FormatConstants.FOOTER_BYTES);
        if (footerBytes.length < FormatConstants.FOOTER_BYTES) {
            throw new InvalidFormatException("Truncated or non-empty container footer");
        }
        if (in.read() != -1) {
            throw new InvalidFormatException("Unexpected trailing bytes after footer");
        }
        ContainerFooter footer = ContainerFooter.fromBytes(footerBytes);
        validateFooterMatchesPrelude(prelude, footer, 0L);
        return new EmptyContainer(prelude.header(), prelude.keyEnvelope(), prelude.manifestEnvelope(), footer);
    }

    public static void validateFooterMatchesPrelude(
            ContainerPrelude prelude,
            ContainerFooter footer,
            long expectedObjectRegionLength
    ) {
        if (footer.formatMajor() != prelude.header().formatMajor()
                || footer.formatMinor() != prelude.header().formatMinor()) {
            throw new InvalidFormatException("Footer format version does not match header");
        }
        if (footer.manifestLength() != prelude.manifestEnvelope().totalEncodedBytes()) {
            throw new InvalidFormatException("Footer manifestLength does not match manifest envelope size");
        }
        if (footer.objectRegionLength() != expectedObjectRegionLength) {
            throw new InvalidFormatException("Footer objectRegionLength mismatch");
        }
    }

    private static long copyExact(InputStream in, OutputStream out, long expectedBytes) throws IOException {
        byte[] buffer = new byte[COPY_BUFFER_BYTES];
        long total = 0;
        while (total < expectedBytes) {
            int maxRead = (int) Math.min(buffer.length, expectedBytes - total);
            int read = in.read(buffer, 0, maxRead);
            if (read == -1) {
                break;
            }
            out.write(buffer, 0, read);
            total += read;
        }
        return total;
    }
}
