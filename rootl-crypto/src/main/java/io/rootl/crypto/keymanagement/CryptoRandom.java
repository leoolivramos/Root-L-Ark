package io.rootl.crypto.keymanagement;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.ports.RandomGeneratorPort;
import java.security.SecureRandom;

/** Gerador CSPRNG para salts, DEKs, nonces GCM e prefixos de nonce por objeto. */
public final class CryptoRandom implements RandomGeneratorPort {
    private static final int NONCE_PREFIX_BYTES = 4;
    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public byte[] nextBytes(int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("length must be positive");
        }
        byte[] out = new byte[length];
        secureRandom.nextBytes(out);
        return out;
    }

    public byte[] randomSalt() {
        return nextBytes(ContainerLimits.SALT_BYTES);
    }

    public byte[] randomDek() {
        return nextBytes(ContainerLimits.KEY_BYTES);
    }

    public byte[] randomNonce() {
        return nextBytes(ContainerLimits.GCM_NONCE_BYTES);
    }

    public byte[] randomNoncePrefix() {
        return nextBytes(NONCE_PREFIX_BYTES);
    }
}
