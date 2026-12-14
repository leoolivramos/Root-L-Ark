package io.rootl.format.header;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.format.manifest.ManifestEnvelope;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Rodapé estrutural determinístico de 40 bytes que permite detectar truncamento e validar o layout final.
 */
public record ContainerFooter(
        int formatMajor,
        int formatMinor,
        int objectCount,
        long manifestOffset,
        long manifestLength,
        long objectRegionLength
) {
    public static final byte[] END_MAGIC = "ENDROOTL".getBytes(StandardCharsets.US_ASCII);
    public static final long EXPECTED_MANIFEST_OFFSET =
            FormatConstants.HEADER_BYTES + FormatConstants.KEY_ENVELOPE_BYTES;

    public ContainerFooter {
        if (formatMajor != FormatConstants.FORMAT_MAJOR) {
            throw new InvalidFormatException("Unsupported footer major version: " + formatMajor);
        }
        if (formatMinor < 0 || formatMinor > 0xFFFF) {
            throw new InvalidFormatException("Invalid footer minor version: " + formatMinor);
        }
        if (objectCount < 0 || objectCount > ContainerLimits.MAX_OBJECT_COUNT) {
            throw new SecurityLimitExceededException("Footer objectCount out of bounds: " + objectCount);
        }
        if (manifestOffset != EXPECTED_MANIFEST_OFFSET) {
            throw new InvalidFormatException("Invalid manifestOffset in footer: " + manifestOffset);
        }
        long minManifest = ManifestEnvelope.HEADER_BYTES + ContainerLimits.GCM_TAG_BYTES;
        long maxManifest = ManifestEnvelope.HEADER_BYTES + (long) ContainerLimits.MAX_MANIFEST_BYTES
                + ContainerLimits.GCM_TAG_BYTES;
        if (manifestLength < minManifest || manifestLength > maxManifest) {
            throw new SecurityLimitExceededException("Footer manifestLength out of bounds: " + manifestLength);
        }
        if (objectRegionLength < 0) {
            throw new InvalidFormatException("Negative objectRegionLength in footer");
        }
    }

    public byte[] toBytes() {
        ByteBuffer buf = ByteBuffer.allocate(FormatConstants.FOOTER_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(END_MAGIC);
        buf.putShort((short) formatMajor);
        buf.putShort((short) formatMinor);
        buf.putInt(objectCount);
        buf.putLong(manifestOffset);
        buf.putLong(manifestLength);
        buf.putLong(objectRegionLength);
        return buf.array();
    }

    public static ContainerFooter fromBytes(byte[] raw) {
        Objects.requireNonNull(raw, "raw footer bytes must not be null");
        if (raw.length != FormatConstants.FOOTER_BYTES) {
            throw new InvalidFormatException("Footer must be " + FormatConstants.FOOTER_BYTES + " bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[END_MAGIC.length];
        buf.get(magic);
        if (!Arrays.equals(magic, END_MAGIC)) {
            throw new InvalidFormatException("Invalid .rootl footer end magic");
        }
        int major = Short.toUnsignedInt(buf.getShort());
        int minor = Short.toUnsignedInt(buf.getShort());
        long unsignedCount = Integer.toUnsignedLong(buf.getInt());
        if (unsignedCount > ContainerLimits.MAX_OBJECT_COUNT) {
            throw new SecurityLimitExceededException("Footer objectCount exceeds limit: " + unsignedCount);
        }
        long manifestOffset = buf.getLong();
        long manifestLength = buf.getLong();
        long objectRegionLength = buf.getLong();
        return new ContainerFooter(major, minor, (int) unsignedCount, manifestOffset, manifestLength, objectRegionLength);
    }
}
