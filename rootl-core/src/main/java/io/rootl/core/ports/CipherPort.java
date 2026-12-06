package io.rootl.core.ports;

/** Port for AEAD encryption and decryption (AES-256-GCM in v1). */
public interface CipherPort {
    byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad);

    byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad);
}
