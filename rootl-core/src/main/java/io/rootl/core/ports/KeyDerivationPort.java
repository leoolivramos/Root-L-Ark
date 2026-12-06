package io.rootl.core.ports;

/** Port for deriving a Key Encryption Key (KEK) from a master password and salt. */
public interface KeyDerivationPort {
    byte[] deriveKey(char[] password, byte[] salt, int memoryKiB, int iterations, int parallelism, int outputBytes);
}
