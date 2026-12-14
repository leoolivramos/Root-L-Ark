package io.rootl.format.header;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.WrappedKey;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Codec binário determinístico de 64 bytes para a seção Key Envelope de um contêiner `.rootl` v1.
 */
public record KeyEnvelope(
        int wrapAlgorithm,
        byte[] wrapNonce,
        byte[] encryptedDek,
        byte[] wrapTag
) {
    public KeyEnvelope {
        Objects.requireNonNull(wrapNonce, "wrapNonce must not be null");
        Objects.requireNonNull(encryptedDek, "encryptedDek must not be null");
        Objects.requireNonNull(wrapTag, "wrapTag must not be null");
        if (wrapAlgorithm != FormatConstants.WRAP_AES_256_GCM) {
            throw new InvalidFormatException("Unsupported wrap algorithm: " + wrapAlgorithm);
        }
        if (wrapNonce.length != ContainerLimits.GCM_NONCE_BYTES) {
            throw new InvalidFormatException("wrapNonce must be 12 bytes");
        }
        if (encryptedDek.length != ContainerLimits.KEY_BYTES) {
            throw new InvalidFormatException("encryptedDek must be 32 bytes");
        }
        if (wrapTag.length != ContainerLimits.GCM_TAG_BYTES) {
            throw new InvalidFormatException("wrapTag must be 16 bytes");
        }
        wrapNonce = wrapNonce.clone();
        encryptedDek = encryptedDek.clone();
        wrapTag = wrapTag.clone();
    }

    public static KeyEnvelope fromWrappedKey(WrappedKey wrappedKey) {
        Objects.requireNonNull(wrappedKey, "wrappedKey must not be null");
        return new KeyEnvelope(
                wrappedKey.algorithm(),
                wrappedKey.nonce(),
                wrappedKey.encryptedDek(),
                wrappedKey.authTag()
        );
    }

    public WrappedKey toWrappedKey() {
        return new WrappedKey(wrapAlgorithm, wrapNonce, encryptedDek, wrapTag);
    }

    public byte[] toBytes() {
        ByteBuffer buf = ByteBuffer.allocate(FormatConstants.KEY_ENVELOPE_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put((byte) wrapAlgorithm);
        buf.put(new byte[3]); // reserved
        buf.put(wrapNonce);
        buf.put(encryptedDek);
        buf.put(wrapTag);
        return buf.array();
    }

    public static KeyEnvelope fromBytes(byte[] raw) {
        Objects.requireNonNull(raw, "raw key envelope bytes must not be null");
        if (raw.length != FormatConstants.KEY_ENVELOPE_BYTES) {
            throw new InvalidFormatException("KeyEnvelope must be " + FormatConstants.KEY_ENVELOPE_BYTES + " bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        int alg = Byte.toUnsignedInt(buf.get());
        byte[] reserved = new byte[3];
        buf.get(reserved);
        if (reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0) {
            throw new InvalidFormatException("Non-zero reserved bytes in KeyEnvelope");
        }
        byte[] nonce = new byte[ContainerLimits.GCM_NONCE_BYTES];
        buf.get(nonce);
        byte[] encDek = new byte[ContainerLimits.KEY_BYTES];
        buf.get(encDek);
        byte[] tag = new byte[ContainerLimits.GCM_TAG_BYTES];
        buf.get(tag);
        return new KeyEnvelope(alg, nonce, encDek, tag);
    }

    @Override
    public byte[] wrapNonce() {
        return wrapNonce.clone();
    }

    @Override
    public byte[] encryptedDek() {
        return encryptedDek.clone();
    }

    @Override
    public byte[] wrapTag() {
        return wrapTag.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof KeyEnvelope that)) return false;
        return wrapAlgorithm == that.wrapAlgorithm
                && Arrays.equals(wrapNonce, that.wrapNonce)
                && Arrays.equals(encryptedDek, that.encryptedDek)
                && Arrays.equals(wrapTag, that.wrapTag);
    }

    @Override
    public int hashCode() {
        int result = Integer.hashCode(wrapAlgorithm);
        result = 31 * result + Arrays.hashCode(wrapNonce);
        result = 31 * result + Arrays.hashCode(encryptedDek);
        result = 31 * result + Arrays.hashCode(wrapTag);
        return result;
    }
}
