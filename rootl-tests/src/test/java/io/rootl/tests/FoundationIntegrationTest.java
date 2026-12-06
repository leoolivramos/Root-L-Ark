package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.application.info.ApplicationMetadata;
import io.rootl.cli.RootlArkCli;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.model.ContainerId;
import io.rootl.crypto.encryption.AesGcmCipher;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class FoundationIntegrationTest {
    @Test
    void headerBytesBindAsAadInKeyEnvelopeSimulation() {
        SecureRandom rng = new SecureRandom();
        byte[] salt = new byte[ContainerLimits.SALT_BYTES];
        byte[] kek = new byte[ContainerLimits.KEY_BYTES];
        byte[] dek = new byte[ContainerLimits.KEY_BYTES];
        byte[] nonce = new byte[ContainerLimits.GCM_NONCE_BYTES];
        rng.nextBytes(salt);
        rng.nextBytes(kek);
        rng.nextBytes(dek);
        rng.nextBytes(nonce);

        ContainerHeader header = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                salt,
                ContainerId.random()
        );

        byte[] headerBytes = header.toBytes();
        AesGcmCipher cipher = new AesGcmCipher();
        byte[] wrappedDek = cipher.encrypt(kek, nonce, dek, headerBytes);

        // Tamper KDF iterations byte inside header -> AAD mismatch must reject unwrap
        byte[] tamperedHeader = headerBytes.clone();
        tamperedHeader[0x17] ^= 0x01;
        assertThrows(AuthenticationFailedException.class,
                () -> cipher.decrypt(kek, nonce, wrappedDek, tamperedHeader));
    }

    @Test
    void cliDisplaysHelpAndProductName() {
        assertEquals("RootL Ark", ApplicationMetadata.PRODUCT_NAME);
        int exitCode = new CommandLine(new RootlArkCli()).execute("--help");
        assertEquals(0, exitCode);
    }
}
