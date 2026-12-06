package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.WrappedKey;
import io.rootl.crypto.derivation.HkdfSha256;
import io.rootl.crypto.encryption.AesGcmCipher;
import io.rootl.crypto.encryption.ChunkAad;
import io.rootl.crypto.encryption.ChunkNonce;
import io.rootl.crypto.kdf.Argon2KeyDerivation;
import io.rootl.crypto.keymanagement.CryptoRandom;
import io.rootl.crypto.keymanagement.KeyContext;
import io.rootl.crypto.keymanagement.KeyWrapService;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class Phase1CryptoIntegrationTest {
    @Test
    void fullKeyHierarchyEnvelopeSerializationAndPasswordRotation() {
        CryptoRandom rng = new CryptoRandom();
        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        AesGcmCipher cipher = new AesGcmCipher();
        KeyWrapService keyWrap = new KeyWrapService(cipher);
        HkdfSha256 hkdf = new HkdfSha256();

        ContainerId containerId = ContainerId.random();
        byte[] initialSalt = rng.randomSalt();
        ContainerHeader initialHeader = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                initialSalt,
                containerId
        );

        char[] oldPassword = "initial-strong-password".toCharArray();
        byte[] dek = rng.randomDek();
        byte[] oldKek = kdf.deriveKey(oldPassword, initialSalt, initialHeader.kdfMemoryKiB(),
                initialHeader.kdfIterations(), initialHeader.kdfParallelism(), ContainerLimits.KEY_BYTES);

        WrappedKey wrapped = keyWrap.wrapDek(oldKek, dek, rng.randomNonce(), initialHeader.toBytes());
        byte[] envelopeBytes = KeyEnvelope.fromWrappedKey(wrapped).toBytes();

        // Parse header + envelope and encrypt a chunk under ObjectSubkey
        ContainerHeader parsedHeader = ContainerHeader.fromBytes(initialHeader.toBytes());
        KeyEnvelope parsedEnvelope = KeyEnvelope.fromBytes(envelopeBytes);
        byte[] unwrappedDek = keyWrap.unwrapDek(oldKek, parsedEnvelope.toWrappedKey(), parsedHeader.toBytes());

        ObjectId objectId = ObjectId.random();
        byte[] nonce = ChunkNonce.forChunk(rng.randomNoncePrefix(), 0);
        byte[] plaintext = "Multimedia payload bytes for RootL Ark".getBytes(StandardCharsets.UTF_8);
        byte[] chunkAad = ChunkAad.build(1, 0, containerId, objectId, 0, plaintext.length, CompressionAlgorithm.NONE);

        byte[] ciphertext;
        try (KeyContext ctx = KeyContext.forContainer(unwrappedDek, containerId, hkdf)) {
            byte[] objectSubkey = ctx.deriveObjectSubkey(objectId);
            ciphertext = cipher.encrypt(objectSubkey, nonce, plaintext, chunkAad);
        }

        // Simulate password rotation (re-wrapping the same DEK with a new salt and new KEK)
        char[] newPassword = "rotated-master-password".toCharArray();
        byte[] newSalt = rng.randomSalt();
        ContainerHeader rotatedHeader = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                newSalt,
                containerId
        );
        byte[] newKek = kdf.deriveKey(newPassword, newSalt, rotatedHeader.kdfMemoryKiB(),
                rotatedHeader.kdfIterations(), rotatedHeader.kdfParallelism(), ContainerLimits.KEY_BYTES);
        byte[] rotatedEnvelopeBytes = KeyEnvelope.fromWrappedKey(
                keyWrap.wrapDek(newKek, unwrappedDek, rng.randomNonce(), rotatedHeader.toBytes())
        ).toBytes();

        // Old KEK must be rejected on rotated envelope
        KeyEnvelope rotatedParsedEnvelope = KeyEnvelope.fromBytes(rotatedEnvelopeBytes);
        assertThrows(AuthenticationFailedException.class,
                () -> keyWrap.unwrapDek(oldKek, rotatedParsedEnvelope.toWrappedKey(), rotatedHeader.toBytes()));

        // New KEK unwraps the same DEK and decrypts the original chunk without re-encrypting objects
        byte[] recoveredDek = keyWrap.unwrapDek(newKek, rotatedParsedEnvelope.toWrappedKey(), rotatedHeader.toBytes());
        try (KeyContext ctx = KeyContext.forContainer(recoveredDek, containerId, hkdf)) {
            byte[] decrypted = cipher.decrypt(ctx.deriveObjectSubkey(objectId), nonce, ciphertext, chunkAad);
            assertArrayEquals(plaintext, decrypted);
        }
    }
}
