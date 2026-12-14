package io.rootl.core.ports;

/** Porta para cifragem e decifragem autenticada AEAD (AES-256-GCM na v1). */
public interface CipherPort {
    byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad);

    byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad);
}
