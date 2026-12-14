package io.rootl.crypto.encryption;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.ports.CipherPort;
import java.security.GeneralSecurityException;
import java.util.Objects;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Implementação de {@link CipherPort} utilizando cifragem autenticada AES-256-GCM. */
public final class AesGcmCipher implements CipherPort {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int TAG_BITS = ContainerLimits.GCM_TAG_BYTES * 8;

    @Override
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        validateKeyAndNonce(key, nonce);
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("AES-256-GCM encryption failed", ex);
        }
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad) {
        validateKeyAndNonce(key, nonce);
        Objects.requireNonNull(ciphertextWithTag, "ciphertextWithTag must not be null");
        if (ciphertextWithTag.length < ContainerLimits.GCM_TAG_BYTES) {
            throw new AuthenticationFailedException("Ciphertext shorter than GCM authentication tag");
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertextWithTag);
        } catch (AEADBadTagException ex) {
            throw new AuthenticationFailedException("Authentication tag verification failed", ex);
        } catch (GeneralSecurityException ex) {
            throw new AuthenticationFailedException("AES-256-GCM decryption failed", ex);
        }
    }

    private static void validateKeyAndNonce(byte[] key, byte[] nonce) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(nonce, "nonce must not be null");
        if (key.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("AES-256 requires a 32-byte key");
        }
        if (nonce.length != ContainerLimits.GCM_NONCE_BYTES) {
            throw new IllegalArgumentException("AES-GCM requires a 12-byte nonce");
        }
    }
}
