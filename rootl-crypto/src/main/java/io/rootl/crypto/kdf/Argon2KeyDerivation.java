package io.rootl.crypto.kdf;

import io.rootl.core.ports.KeyDerivationPort;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Implementação da derivação de chaves Argon2id utilizando o provedor Bouncy Castle. */
public final class Argon2KeyDerivation implements KeyDerivationPort {
    @Override
    public byte[] deriveKey(char[] password, byte[] salt, int memoryKiB, int iterations, int parallelism, int outputBytes) {
        Objects.requireNonNull(password, "password must not be null");
        Objects.requireNonNull(salt, "salt must not be null");
        if (salt.length < 8) {
            throw new IllegalArgumentException("Salt must be at least 8 bytes");
        }
        if (outputBytes < 16 || outputBytes > 128) {
            throw new IllegalArgumentException("Invalid derived key length: " + outputBytes);
        }

        Argon2Params validated = new Argon2Params(memoryKiB, iterations, parallelism);
        byte[] passwordBytes = toUtf8Bytes(password);
        try {
            return deriveRaw(passwordBytes, salt, validated, outputBytes);
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    /**
     * Auxiliar acessível no pacote para validar vetores oficiais da RFC 9106 que usam
     * parâmetros fora das faixas padrão do contêiner.
     */
    byte[] deriveRawUnchecked(byte[] passwordBytes, byte[] salt, int memoryKiB, int iterations, int parallelism, int outputBytes) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(memoryKiB)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[outputBytes];
        generator.generateBytes(passwordBytes, out);
        return out;
    }

    private byte[] deriveRaw(byte[] passwordBytes, byte[] salt, Argon2Params params, int outputBytes) {
        return deriveRawUnchecked(
                passwordBytes,
                salt,
                params.memoryKiB(),
                params.iterations(),
                params.parallelism(),
                outputBytes
        );
    }

    private static byte[] toUtf8Bytes(char[] chars) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        if (encoded.hasArray()) {
            Arrays.fill(encoded.array(), (byte) 0);
        }
        return bytes;
    }
}
