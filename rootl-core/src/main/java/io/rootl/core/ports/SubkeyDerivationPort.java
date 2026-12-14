package io.rootl.core.ports;

/** Porta para derivação de subchaves com separação explícita de domínio via HKDF. */
public interface SubkeyDerivationPort {
    byte[] derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int outputBytes);
}
