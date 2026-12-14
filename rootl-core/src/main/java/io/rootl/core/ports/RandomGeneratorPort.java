package io.rootl.core.ports;

/** Porta para geração criptograficamente segura de bytes aleatórios (CSPRNG). */
public interface RandomGeneratorPort {
    byte[] nextBytes(int length);
}
