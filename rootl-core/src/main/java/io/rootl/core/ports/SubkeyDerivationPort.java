package io.rootl.core.ports;

/** Port for HKDF-based domain-separated subkey derivation. */
public interface SubkeyDerivationPort {
    byte[] derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int outputBytes);
}
