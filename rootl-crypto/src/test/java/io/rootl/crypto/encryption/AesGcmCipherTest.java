package io.rootl.crypto.encryption;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.crypto.kdf.Argon2Params;
import io.rootl.crypto.keymanagement.KeyContext;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

class AesGcmCipherTest {
    private static final SecureRandom RNG = new SecureRandom();

    @Test
    void encryptDecryptRoundTripWithAad() {
        byte[] key = randomBytes(32);
        byte[] nonce = randomBytes(12);
        byte[] aad = "header-aad".getBytes(StandardCharsets.UTF_8);
        byte[] plaintext = "RootL Ark confidential payload".getBytes(StandardCharsets.UTF_8);

        AesGcmCipher cipher = new AesGcmCipher();
        byte[] sealed = cipher.encrypt(key, nonce, plaintext, aad);
        byte[] opened = cipher.decrypt(key, nonce, sealed, aad);
        assertArrayEquals(plaintext, opened);
    }

    @Test
    void rejectsTamperedAadOrCiphertext() {
        byte[] key = randomBytes(32);
        byte[] nonce = randomBytes(12);
        byte[] aad = "header-aad".getBytes(StandardCharsets.UTF_8);
        byte[] plaintext = "secret".getBytes(StandardCharsets.UTF_8);

        AesGcmCipher cipher = new AesGcmCipher();
        byte[] sealed = cipher.encrypt(key, nonce, plaintext, aad);

        byte[] wrongAad = "tampered".getBytes(StandardCharsets.UTF_8);
        assertThrows(AuthenticationFailedException.class, () -> cipher.decrypt(key, nonce, sealed, wrongAad));

        sealed[0] ^= 0x01;
        assertThrows(AuthenticationFailedException.class, () -> cipher.decrypt(key, nonce, sealed, aad));
    }

    @Test
    void argon2ParamsRejectExcessiveMemory() {
        assertThrows(SecurityLimitExceededException.class, () -> new Argon2Params(2_000_000, 3, 1));
    }

    @Test
    void keyContextPreventsUseAfterClose() {
        KeyContext ctx = new KeyContext(randomBytes(32));
        ctx.close();
        assertThrows(IllegalStateException.class, ctx::dekCopy);
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RNG.nextBytes(bytes);
        return bytes;
    }
}
