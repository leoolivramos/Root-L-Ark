package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.RootlException;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.WrappedKey;
import io.rootl.crypto.derivation.HkdfSha256;
import io.rootl.crypto.encryption.AesGcmCipher;
import io.rootl.crypto.kdf.Argon2KeyDerivation;
import io.rootl.crypto.keymanagement.CryptoRandom;
import io.rootl.crypto.keymanagement.KeyContext;
import io.rootl.crypto.keymanagement.KeyWrapService;
import io.rootl.format.header.ContainerFooter;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ContainerManifest;
import io.rootl.format.manifest.ManifestCodec;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.format.parser.ChunkFrame;
import io.rootl.format.serializer.ContainerStreamCodec;
import io.rootl.integrity.merkle.Sha256MerkleTree;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

class Phase2EmptyContainerTest {
    @Test
    void createsAndReopensEncryptedEmptyContainer() throws Exception {
        CryptoRandom rng = new CryptoRandom();
        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        AesGcmCipher cipher = new AesGcmCipher();
        KeyWrapService keyWrap = new KeyWrapService(cipher);
        HkdfSha256 hkdf = new HkdfSha256();
        Sha256MerkleTree merkle = new Sha256MerkleTree();

        char[] password = "phase2-vault-password".toCharArray();
        ContainerId containerId = ContainerId.random();
        byte[] salt = rng.randomSalt();
        ContainerHeader header = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                salt,
                containerId
        );

        byte[] dek = rng.randomDek();
        byte[] kek = kdf.deriveKey(password, salt, header.kdfMemoryKiB(),
                header.kdfIterations(), header.kdfParallelism(), ContainerLimits.KEY_BYTES);
        WrappedKey wrappedDek = keyWrap.wrapDek(kek, dek, rng.randomNonce(), header.toBytes());
        KeyEnvelope keyEnvelope = KeyEnvelope.fromWrappedKey(wrappedDek);

        byte[] emptyMerkleRoot = merkle.computeRoot(List.of());
        ContainerManifest manifest = new ContainerManifest(1_700_000_000_000L, 1_700_000_000_000L,
                emptyMerkleRoot, List.of());
        byte[] manifestPlain = ManifestCodec.serialize(manifest);
        byte[] manifestNonce = rng.randomNonce();

        ManifestEnvelope manifestEnvelope;
        try (KeyContext ctx = KeyContext.forContainer(dek, containerId, hkdf)) {
            byte[] manifestAad = ManifestEnvelope.buildAad(
                    header, ManifestEnvelope.MANIFEST_VERSION_1, 0, manifestPlain.length);
            byte[] sealed = cipher.encrypt(ctx.manifestKeyCopy(), manifestNonce, manifestPlain, manifestAad);
            byte[] ct = Arrays.copyOfRange(sealed, 0, manifestPlain.length);
            byte[] tag = Arrays.copyOfRange(sealed, manifestPlain.length, sealed.length);
            manifestEnvelope = new ManifestEnvelope(ManifestEnvelope.MANIFEST_VERSION_1, 0, manifestNonce, ct, tag);
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ContainerStreamCodec.writeContainer(
                out, header, keyEnvelope, manifestEnvelope, InputStream.nullInputStream(), 0L, 0);
        byte[] containerBytes = out.toByteArray();

        // Reopen and authenticate empty container
        ContainerStreamCodec.EmptyContainer opened =
                ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(containerBytes));
        byte[] reopenedKek = kdf.deriveKey(password, opened.header().salt(), opened.header().kdfMemoryKiB(),
                opened.header().kdfIterations(), opened.header().kdfParallelism(), ContainerLimits.KEY_BYTES);
        byte[] reopenedDek = keyWrap.unwrapDek(
                reopenedKek, opened.keyEnvelope().toWrappedKey(), opened.header().toBytes());

        try (KeyContext ctx = KeyContext.forContainer(reopenedDek, opened.header().containerId(), hkdf)) {
            byte[] decryptedManifest = cipher.decrypt(
                    ctx.manifestKeyCopy(),
                    opened.manifestEnvelope().manifestNonce(),
                    opened.manifestEnvelope().ciphertextWithTag(),
                    opened.manifestEnvelope().buildAad(opened.header())
            );
            ContainerManifest parsedManifest = ManifestCodec.deserialize(decryptedManifest);
            assertEquals(manifest, parsedManifest);
            assertTrue(parsedManifest.entries().isEmpty());
        }

        // Wrong password must fail authentication
        byte[] wrongKek = kdf.deriveKey("wrong-pass".toCharArray(), opened.header().salt(),
                opened.header().kdfMemoryKiB(), opened.header().kdfIterations(),
                opened.header().kdfParallelism(), ContainerLimits.KEY_BYTES);
        assertThrows(AuthenticationFailedException.class, () -> keyWrap.unwrapDek(
                wrongKek, opened.keyEnvelope().toWrappedKey(), opened.header().toBytes()));

        // Tampered manifest byte must fail GCM tag verification
        byte[] tamperedManifest = containerBytes.clone();
        tamperedManifest[FormatConstants.HEADER_BYTES + FormatConstants.KEY_ENVELOPE_BYTES + 22] ^= 0x01;
        ContainerStreamCodec.EmptyContainer parsedTampered =
                ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(tamperedManifest));
        try (KeyContext ctx = KeyContext.forContainer(reopenedDek, parsedTampered.header().containerId(), hkdf)) {
            assertThrows(AuthenticationFailedException.class, () -> cipher.decrypt(
                    ctx.manifestKeyCopy(),
                    parsedTampered.manifestEnvelope().manifestNonce(),
                    parsedTampered.manifestEnvelope().ciphertextWithTag(),
                    parsedTampered.manifestEnvelope().buildAad(parsedTampered.header())
            ));
        }

        // Truncated container must fail format parsing
        byte[] truncated = Arrays.copyOf(containerBytes, containerBytes.length - 5);
        assertThrows(InvalidFormatException.class,
                () -> ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(truncated)));
    }

    @Test
    void parserFuzzingOnlyProducesControlledDomainExceptions() throws IOException {
        Random deterministic = new Random(0x524F4F544CL);
        for (int i = 0; i < 250; i++) {
            int len = deterministic.nextInt(512);
            byte[] fuzz = new byte[len];
            deterministic.nextBytes(fuzz);

            assertOnlyDomainException(() -> ContainerHeader.fromBytes(fuzz));
            assertOnlyDomainException(() -> KeyEnvelope.fromBytes(fuzz));
            assertOnlyDomainException(() -> ContainerFooter.fromBytes(fuzz));
            assertOnlyDomainException(() -> ManifestCodec.deserialize(fuzz));
            assertOnlyDomainException(() -> ManifestEnvelope.readFrom(new ByteArrayInputStream(fuzz)));
            assertOnlyDomainException(() -> ChunkFrame.readFrom(
                    new ByteArrayInputStream(fuzz), 0, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES));
            assertOnlyDomainException(() -> ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(fuzz)));
        }
    }

    @FunctionalInterface
    private interface ThrowingAction {
        void run() throws Exception;
    }

    private static void assertOnlyDomainException(ThrowingAction action) {
        try {
            action.run();
        } catch (RootlException expected) {
            // Expected controlled domain rejection
        } catch (Throwable unexpected) {
            throw new AssertionError("Unexpected non-domain exception from parser: " + unexpected, unexpected);
        }
    }
}
