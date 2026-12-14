package io.rootl.core.ports;

/** Porta de domínio para derivar uma KEK (Key Encryption Key) a partir da senha-mestra e do salt. */
public interface KeyDerivationPort {
    byte[] deriveKey(char[] password, byte[] salt, int memoryKiB, int iterations, int parallelism, int outputBytes);
}
