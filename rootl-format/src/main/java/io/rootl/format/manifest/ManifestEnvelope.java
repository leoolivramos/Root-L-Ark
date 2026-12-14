package io.rootl.format.manifest;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Envelope binário que enquadra o manifesto criptografado junto com seu nonce e tag de autenticação GCM.
 */
public record ManifestEnvelope(
        int manifestVersion,
        int flags,
        byte[] manifestNonce,
        byte[] ciphertext,
        byte[] authTag
) {
    public static final int MANIFEST_VERSION_1 = 1;
    public static final int HEADER_BYTES = 2 + 2 + ContainerLimits.GCM_NONCE_BYTES + 4;
    private static final int AAD_BYTES = FormatConstants.HEADER_BYTES + 2 + 2 + 4;

    public ManifestEnvelope {
        Objects.requireNonNull(manifestNonce, "manifestNonce must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        Objects.requireNonNull(authTag, "authTag must not be null");

        if (manifestVersion != MANIFEST_VERSION_1) {
            throw new InvalidFormatException("Unsupported manifest version: " + manifestVersion);
        }
        if (flags != 0) {
            throw new InvalidFormatException("Unsupported manifest flags: 0x" + Integer.toHexString(flags));
        }
        if (manifestNonce.length != ContainerLimits.GCM_NONCE_BYTES) {
            throw new InvalidFormatException("manifestNonce must be 12 bytes");
        }
        if (ciphertext.length > ContainerLimits.MAX_MANIFEST_BYTES) {
            throw new SecurityLimitExceededException("Manifest ciphertext exceeds max size: " + ciphertext.length);
        }
        if (authTag.length != ContainerLimits.GCM_TAG_BYTES) {
            throw new InvalidFormatException("authTag must be 16 bytes");
        }

        manifestNonce = manifestNonce.clone();
        ciphertext = ciphertext.clone();
        authTag = authTag.clone();
    }

    public static byte[] buildAad(ContainerHeader header, int manifestVersion, int flags, int ciphertextLength) {
        Objects.requireNonNull(header, "header must not be null");
        ByteBuffer buf = ByteBuffer.allocate(AAD_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(header.toBytes());
        buf.putShort((short) manifestVersion);
        buf.putShort((short) flags);
        buf.putInt(ciphertextLength);
        return buf.array();
    }

    public byte[] buildAad(ContainerHeader header) {
        return buildAad(header, manifestVersion, flags, ciphertext.length);
    }

    public byte[] ciphertextWithTag() {
        byte[] combined = new byte[ciphertext.length + authTag.length];
        System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
        System.arraycopy(authTag, 0, combined, ciphertext.length, authTag.length);
        return combined;
    }

    public int totalEncodedBytes() {
        return HEADER_BYTES + ciphertext.length + authTag.length;
    }

    public void writeTo(OutputStream out) throws IOException {
        Objects.requireNonNull(out, "out must not be null");
        ByteBuffer prefix = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN);
        prefix.putShort((short) manifestVersion);
        prefix.putShort((short) flags);
        prefix.put(manifestNonce);
        prefix.putInt(ciphertext.length);
        out.write(prefix.array());
        out.write(ciphertext);
        out.write(authTag);
    }

    public static ManifestEnvelope readFrom(InputStream in) throws IOException {
        Objects.requireNonNull(in, "in must not be null");
        byte[] prefixBytes = in.readNBytes(HEADER_BYTES);
        if (prefixBytes.length < HEADER_BYTES) {
            throw new InvalidFormatException("Truncated manifest envelope header");
        }
        ByteBuffer prefix = ByteBuffer.wrap(prefixBytes).order(ByteOrder.BIG_ENDIAN);
        int version = Short.toUnsignedInt(prefix.getShort());
        int flags = Short.toUnsignedInt(prefix.getShort());
        byte[] nonce = new byte[ContainerLimits.GCM_NONCE_BYTES];
        prefix.get(nonce);
        long unsignedLen = Integer.toUnsignedLong(prefix.getInt());

        if (version != MANIFEST_VERSION_1) {
            throw new InvalidFormatException("Unsupported manifest version: " + version);
        }
        if (flags != 0) {
            throw new InvalidFormatException("Unsupported manifest flags: 0x" + Integer.toHexString(flags));
        }
        if (unsignedLen > ContainerLimits.MAX_MANIFEST_BYTES) {
            throw new SecurityLimitExceededException("Declared manifest ciphertext exceeds max size: " + unsignedLen);
        }

        int ctLen = (int) unsignedLen;
        byte[] ct = in.readNBytes(ctLen);
        if (ct.length < ctLen) {
            throw new InvalidFormatException("Truncated manifest ciphertext");
        }
        byte[] tag = in.readNBytes(ContainerLimits.GCM_TAG_BYTES);
        if (tag.length < ContainerLimits.GCM_TAG_BYTES) {
            throw new InvalidFormatException("Truncated manifest authentication tag");
        }
        return new ManifestEnvelope(version, flags, nonce, ct, tag);
    }

    @Override
    public byte[] manifestNonce() {
        return manifestNonce.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] authTag() {
        return authTag.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ManifestEnvelope that)) return false;
        return manifestVersion == that.manifestVersion
                && flags == that.flags
                && Arrays.equals(manifestNonce, that.manifestNonce)
                && Arrays.equals(ciphertext, that.ciphertext)
                && Arrays.equals(authTag, that.authTag);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(manifestVersion, flags);
        result = 31 * result + Arrays.hashCode(manifestNonce);
        result = 31 * result + Arrays.hashCode(ciphertext);
        result = 31 * result + Arrays.hashCode(authTag);
        return result;
    }
}
