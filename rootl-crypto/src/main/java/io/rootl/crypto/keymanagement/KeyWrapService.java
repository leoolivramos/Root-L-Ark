package io.rootl.crypto.keymanagement;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.WrappedKey;
import io.rootl.core.ports.CipherPort;
import java.util.Arrays;
import java.util.Objects;

/**
 * Protege e desempacota a DEK de 256 bits usando a KEK via AES-256-GCM, vinculando
 * os 64 bytes do cabeçalho externo e os metadados de wrap como AAD.
 */
public final class KeyWrapService {
    public static final int ALG_AES_256_GCM = 0x01;
    private static final int HEADER_BYTES = 64;
    private static final int WRAP_METADATA_BYTES = 4;

    private final CipherPort cipher;

    public KeyWrapService(CipherPort cipher) {
        this.cipher = Objects.requireNonNull(cipher, "cipher must not be null");
    }

    public WrappedKey wrapDek(byte[] kek, byte[] dek, byte[] wrapNonce, byte[] headerBytes) {
        Objects.requireNonNull(kek, "kek must not be null");
        Objects.requireNonNull(dek, "dek must not be null");
        Objects.requireNonNull(wrapNonce, "wrapNonce must not be null");
        validateHeaderBytes(headerBytes);
        if (dek.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("DEK must be 32 bytes");
        }

        byte[] aad = buildWrapAad(headerBytes, ALG_AES_256_GCM);
        byte[] sealed = cipher.encrypt(kek, wrapNonce, dek, aad);
        byte[] encryptedDek = Arrays.copyOfRange(sealed, 0, ContainerLimits.KEY_BYTES);
        byte[] authTag = Arrays.copyOfRange(sealed, ContainerLimits.KEY_BYTES, sealed.length);
        return new WrappedKey(ALG_AES_256_GCM, wrapNonce, encryptedDek, authTag);
    }

    public byte[] unwrapDek(byte[] kek, WrappedKey wrappedKey, byte[] headerBytes) {
        Objects.requireNonNull(kek, "kek must not be null");
        Objects.requireNonNull(wrappedKey, "wrappedKey must not be null");
        validateHeaderBytes(headerBytes);
        if (wrappedKey.algorithm() != ALG_AES_256_GCM) {
            throw new InvalidFormatException("Unsupported key wrap algorithm: " + wrappedKey.algorithm());
        }

        byte[] encryptedDek = wrappedKey.encryptedDek();
        byte[] tag = wrappedKey.authTag();
        byte[] sealed = new byte[encryptedDek.length + tag.length];
        System.arraycopy(encryptedDek, 0, sealed, 0, encryptedDek.length);
        System.arraycopy(tag, 0, sealed, encryptedDek.length, tag.length);

        byte[] aad = buildWrapAad(headerBytes, wrappedKey.algorithm());
        return cipher.decrypt(kek, wrappedKey.nonce(), sealed, aad);
    }

    private static byte[] buildWrapAad(byte[] headerBytes, int wrapAlgorithm) {
        byte[] aad = new byte[HEADER_BYTES + WRAP_METADATA_BYTES];
        System.arraycopy(headerBytes, 0, aad, 0, HEADER_BYTES);
        aad[HEADER_BYTES] = (byte) wrapAlgorithm;
        return aad;
    }

    private static void validateHeaderBytes(byte[] headerBytes) {
        Objects.requireNonNull(headerBytes, "headerBytes must not be null");
        if (headerBytes.length != HEADER_BYTES) {
            throw new IllegalArgumentException("Header AAD must be exactly " + HEADER_BYTES + " bytes");
        }
    }
}
