package io.rootl.format.parser;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Quadro binário determinístico que representa um único chunk cifrado de objeto.
 */
public record ChunkFrame(
        int chunkIndex,
        int plaintextLength,
        byte[] nonce,
        byte[] ciphertext,
        byte[] authTag
) {
    public static final int HEADER_BYTES = 4 + 4 + 4 + ContainerLimits.GCM_NONCE_BYTES;

    public ChunkFrame {
        Objects.requireNonNull(nonce, "nonce must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        Objects.requireNonNull(authTag, "authTag must not be null");

        if (chunkIndex < 0) {
            throw new InvalidFormatException("chunkIndex must be non-negative: " + chunkIndex);
        }
        if (plaintextLength < 0 || plaintextLength > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("plaintextLength outside allowed chunk bounds: " + plaintextLength);
        }
        if (ciphertext.length != plaintextLength) {
            throw new InvalidFormatException("ciphertext length must match plaintext length in AES-GCM");
        }
        if (nonce.length != ContainerLimits.GCM_NONCE_BYTES) {
            throw new InvalidFormatException("Chunk nonce must be 12 bytes");
        }
        if (authTag.length != ContainerLimits.GCM_TAG_BYTES) {
            throw new InvalidFormatException("Chunk authTag must be 16 bytes");
        }

        nonce = nonce.clone();
        ciphertext = ciphertext.clone();
        authTag = authTag.clone();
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
        ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN);
        header.putInt(chunkIndex);
        header.putInt(plaintextLength);
        header.putInt(ciphertext.length);
        header.put(nonce);
        out.write(header.array());
        out.write(ciphertext);
        out.write(authTag);
    }

    public static ChunkFrame readFrom(InputStream in, int expectedChunkIndex, int maxChunkSizeBytes) throws IOException {
        Objects.requireNonNull(in, "in must not be null");
        if (maxChunkSizeBytes < ContainerLimits.MIN_CHUNK_SIZE_BYTES
                || maxChunkSizeBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("Invalid maxChunkSizeBytes: " + maxChunkSizeBytes);
        }
        byte[] headerBytes = in.readNBytes(HEADER_BYTES);
        if (headerBytes.length < HEADER_BYTES) {
            throw new InvalidFormatException("Truncated chunk frame header");
        }
        ByteBuffer header = ByteBuffer.wrap(headerBytes).order(ByteOrder.BIG_ENDIAN);
        long unsignedIdx = Integer.toUnsignedLong(header.getInt());
        if (unsignedIdx != expectedChunkIndex) {
            throw new InvalidFormatException(
                    "Unexpected chunk index: expected " + expectedChunkIndex + ", got " + unsignedIdx);
        }
        long unsignedPlainLen = Integer.toUnsignedLong(header.getInt());
        long unsignedCipherLen = Integer.toUnsignedLong(header.getInt());
        if (unsignedPlainLen > maxChunkSizeBytes || unsignedCipherLen > maxChunkSizeBytes) {
            throw new SecurityLimitExceededException("Chunk length exceeds maxChunkSizeBytes: " + maxChunkSizeBytes);
        }
        if (unsignedPlainLen != unsignedCipherLen) {
            throw new InvalidFormatException("Mismatched plaintext and ciphertext lengths in chunk frame");
        }

        byte[] nonce = new byte[ContainerLimits.GCM_NONCE_BYTES];
        header.get(nonce);

        int len = (int) unsignedCipherLen;
        byte[] ct = in.readNBytes(len);
        if (ct.length < len) {
            throw new InvalidFormatException("Truncated chunk ciphertext");
        }
        byte[] tag = in.readNBytes(ContainerLimits.GCM_TAG_BYTES);
        if (tag.length < ContainerLimits.GCM_TAG_BYTES) {
            throw new InvalidFormatException("Truncated chunk authentication tag");
        }
        return new ChunkFrame(expectedChunkIndex, len, nonce, ct, tag);
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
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
        if (!(o instanceof ChunkFrame that)) return false;
        return chunkIndex == that.chunkIndex
                && plaintextLength == that.plaintextLength
                && Arrays.equals(nonce, that.nonce)
                && Arrays.equals(ciphertext, that.ciphertext)
                && Arrays.equals(authTag, that.authTag);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(chunkIndex, plaintextLength);
        result = 31 * result + Arrays.hashCode(nonce);
        result = 31 * result + Arrays.hashCode(ciphertext);
        result = 31 * result + Arrays.hashCode(authTag);
        return result;
    }
}
