package io.rootl.core.ports;

/** Port for cryptographically secure random byte generation. */
public interface RandomGeneratorPort {
    byte[] nextBytes(int length);
}
