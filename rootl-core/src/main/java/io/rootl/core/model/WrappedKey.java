package io.rootl.core.model;

import io.rootl.core.domain.ContainerLimits;
import java.util.Arrays;
import java.util.Objects;

/**
 * Representação criptográfica de uma DEK encapsulada (algoritmo, nonce, chave cifrada e tag GCM),
 * independente do layout binário do arquivo.
 */
public record WrappedKey(
        int algorithm,
        byte[] nonce,
        byte[] encryptedDek,
        byte[] authTag
) {
    public WrappedKey {
        Objects.requireNonNull(nonce, "nonce must not be null");
        Objects.requireNonNull(encryptedDek, "encryptedDek must not be null");
        Objects.requireNonNull(authTag, "authTag must not be null");

        if (nonce.length != ContainerLimits.GCM_NONCE_BYTES) {
            throw new IllegalArgumentException("WrappedKey nonce must be 12 bytes");
        }
        if (encryptedDek.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("WrappedKey encryptedDek must be 32 bytes");
        }
        if (authTag.length != ContainerLimits.GCM_TAG_BYTES) {
            throw new IllegalArgumentException("WrappedKey authTag must be 16 bytes");
        }
        nonce = nonce.clone();
        encryptedDek = encryptedDek.clone();
        authTag = authTag.clone();
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
    }

    @Override
    public byte[] encryptedDek() {
        return encryptedDek.clone();
    }

    @Override
    public byte[] authTag() {
        return authTag.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof WrappedKey that)) return false;
        return algorithm == that.algorithm
                && Arrays.equals(nonce, that.nonce)
                && Arrays.equals(encryptedDek, that.encryptedDek)
                && Arrays.equals(authTag, that.authTag);
    }

    @Override
    public int hashCode() {
        int result = Integer.hashCode(algorithm);
        result = 31 * result + Arrays.hashCode(nonce);
        result = 31 * result + Arrays.hashCode(encryptedDek);
        result = 31 * result + Arrays.hashCode(authTag);
        return result;
    }
}
