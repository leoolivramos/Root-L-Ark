package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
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
import io.rootl.format.manifest.ContainerManifest;
import io.rootl.format.manifest.ManifestCodec;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.format.parser.ChunkFrame;
import io.rootl.integrity.hash.ChunkLeafDigest;
import io.rootl.integrity.merkle.Sha256MerkleTree;
import io.rootl.storage.chunk.CompressionPolicy;
import io.rootl.storage.chunk.ObjectChunkReader;
import io.rootl.storage.chunk.ObjectChunkWriter;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.transaction.SafePathResolver;
import io.rootl.storage.transaction.StagingArea;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class Phase3ObjectStreamingTest {
    @TempDir
    Path tempDir;

    @Test
    void writesStreamsSelectivelyAndExtractsMultimediaContainer() throws Exception {
        CryptoRandom rng = new CryptoRandom();
        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        AesGcmCipher cipher = new AesGcmCipher();
        KeyWrapService keyWrap = new KeyWrapService(cipher);
        HkdfSha256 hkdf = new HkdfSha256();
        Sha256MerkleTree merkle = new Sha256MerkleTree();

        int chunkSize = ContainerLimits.MIN_CHUNK_SIZE_BYTES;
        char[] password = "streaming-vault-password".toCharArray();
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
                chunkSize,
                salt,
                containerId
        );

        byte[] dek = rng.randomDek();
        byte[] kek = kdf.deriveKey(password, salt, header.kdfMemoryKiB(),
                header.kdfIterations(), header.kdfParallelism(), ContainerLimits.KEY_BYTES);
        WrappedKey wrappedDek = keyWrap.wrapDek(kek, dek, rng.randomNonce(), header.toBytes());
        KeyEnvelope keyEnvelope = KeyEnvelope.fromWrappedKey(wrappedDek);

        byte[] textBytes = "Cláusula contratual confidencial do RootL Ark. ".repeat(300)
                .getBytes(StandardCharsets.UTF_8);
        byte[] videoBytes = new byte[150 * 1024];
        new Random(99L).nextBytes(videoBytes);
        byte[] emptyBytes = new byte[0];

        Map<String, byte[]> sourceFiles = Map.of(
                "docs/contrato.txt", textBytes,
                "midia/video.mp4", videoBytes,
                "vazio.bin", emptyBytes
        );

        Path vaultPath = tempDir.resolve("acervo.rootl");

        // Build object region in disk staging area, then write container atomically
        List<ObjectMetadata> pendingEntries = new ArrayList<>();
        try (KeyContext keyCtx = KeyContext.forContainer(dek, containerId, hkdf);
             StagingArea staging = StagingArea.create(tempDir)) {

            long relativeOffset = 0L;
            try (OutputStream stageOut = staging.openWriteStream()) {
                for (String path : List.of("docs/contrato.txt", "midia/video.mp4", "vazio.bin")) {
                    byte[] content = sourceFiles.get(path);
                    ObjectId objectId = ObjectId.random();
                    CompressionAlgorithm compression = CompressionPolicy.selectForPath(path);
                    byte[] objectKey = keyCtx.deriveObjectSubkey(objectId);
                    byte[] noncePrefix = rng.randomNoncePrefix();
                    List<byte[]> leafDigests = new ArrayList<>();

                    ObjectChunkWriter.WriteResult writeResult = ObjectChunkWriter.writeObject(
                            new ByteArrayInputStream(content),
                            stageOut,
                            chunkSize,
                            compression,
                            (idx, payload) -> {
                                byte[] nonce = ChunkNonce.forChunk(noncePrefix, idx);
                                byte[] aad = ChunkAad.build(
                                        header.formatMajor(), header.formatMinor(),
                                        containerId, objectId, idx, payload.length, compression);
                                byte[] sealed = cipher.encrypt(objectKey, nonce, payload, aad);
                                byte[] ct = Arrays.copyOfRange(sealed, 0, payload.length);
                                byte[] tag = Arrays.copyOfRange(sealed, payload.length, sealed.length);
                                return new ChunkFrame(idx, payload.length, nonce, ct, tag);
                            },
                            frame -> leafDigests.add(ChunkLeafDigest.forChunk(
                                    objectId, frame.chunkIndex(), frame.ciphertext(), frame.authTag()))
                    );

                    byte[] objectRoot = writeResult.chunkCount() == 0
                            ? ChunkLeafDigest.forEmptyObject(objectId)
                            : merkle.computeRoot(leafDigests);

                    pendingEntries.add(new ObjectMetadata(
                            objectId,
                            path,
                            path.endsWith(".mp4") ? "video/mp4" : "application/octet-stream",
                            writeResult.originalSize(),
                            writeResult.storedSize(),
                            1_700_000_000_000L,
                            1_700_000_000_000L,
                            compression,
                            writeResult.chunkCount(),
                            relativeOffset,
                            objectRoot
                    ));
                    relativeOffset += writeResult.encodedBytes();
                }
            }

            List<byte[]> objectRoots = pendingEntries.stream()
                    .sorted(Comparator.comparing(e -> e.objectId().value()))
                    .map(ObjectMetadata::objectMerkleRoot)
                    .toList();
            byte[] globalRoot = merkle.computeRoot(objectRoots);

            // Compute manifest size first with placeholder offsets, then finalize absolute offsets
            ContainerManifest draftManifest = new ContainerManifest(1L, 1L, globalRoot, pendingEntries);
            byte[] draftPlain = ManifestCodec.serialize(draftManifest);
            int manifestEncodedLen = ManifestEnvelope.HEADER_BYTES + draftPlain.length + ContainerLimits.GCM_TAG_BYTES;
            long objectRegionStart = FormatConstants.HEADER_BYTES + FormatConstants.KEY_ENVELOPE_BYTES
                    + manifestEncodedLen;

            List<ObjectMetadata> finalizedEntries = pendingEntries.stream()
                    .map(e -> new ObjectMetadata(
                            e.objectId(),
                            e.relativePath(),
                            e.mimeType(),
                            e.originalSize(),
                            e.storedSize(),
                            e.createdAtEpochMs(),
                            e.modifiedAtEpochMs(),
                            e.compression(),
                            e.chunkCount(),
                            objectRegionStart + e.objectOffset(),
                            e.objectMerkleRoot()
                    ))
                    .toList();

            ContainerManifest finalManifest = new ContainerManifest(1L, 1L, globalRoot, finalizedEntries);
            byte[] manifestPlain = ManifestCodec.serialize(finalManifest);
            byte[] manifestNonce = rng.randomNonce();
            byte[] manifestAad = ManifestEnvelope.buildAad(
                    header, ManifestEnvelope.MANIFEST_VERSION_1, 0, manifestPlain.length);
            byte[] sealedManifest = cipher.encrypt(keyCtx.manifestKeyCopy(), manifestNonce, manifestPlain, manifestAad);
            ManifestEnvelope manifestEnvelope = new ManifestEnvelope(
                    ManifestEnvelope.MANIFEST_VERSION_1,
                    0,
                    manifestNonce,
                    Arrays.copyOfRange(sealedManifest, 0, manifestPlain.length),
                    Arrays.copyOfRange(sealedManifest, manifestPlain.length, sealedManifest.length)
            );

            try (InputStream stageIn = staging.openReadStream()) {
                TransactionalContainerWriter.writeAtomically(
                        vaultPath,
                        header,
                        keyEnvelope,
                        manifestEnvelope,
                        stageIn,
                        staging.sizeBytes(),
                        finalizedEntries.size()
                );
            }
        }

        // Open container from disk and extract objects selectively
        ContainerFileReader.OpenedContainerFile opened = ContainerFileReader.openAndValidateStructure(vaultPath);
        byte[] reopenedKek = kdf.deriveKey(password, opened.prelude().header().salt(),
                opened.prelude().header().kdfMemoryKiB(), opened.prelude().header().kdfIterations(),
                opened.prelude().header().kdfParallelism(), ContainerLimits.KEY_BYTES);
        byte[] reopenedDek = keyWrap.unwrapDek(reopenedKek,
                opened.prelude().keyEnvelope().toWrappedKey(), opened.prelude().header().toBytes());

        Path extractDir = tempDir.resolve("saida");
        try (KeyContext keyCtx = KeyContext.forContainer(reopenedDek, opened.prelude().header().containerId(), hkdf)) {
            byte[] manifestPlain = cipher.decrypt(
                    keyCtx.manifestKeyCopy(),
                    opened.prelude().manifestEnvelope().manifestNonce(),
                    opened.prelude().manifestEnvelope().ciphertextWithTag(),
                    opened.prelude().manifestEnvelope().buildAad(opened.prelude().header())
            );
            ContainerManifest manifest = ManifestCodec.deserialize(manifestPlain);
            assertEquals(3, manifest.entries().size());

            ObjectMetadata textEntry = manifest.entries().get(0);
            assertEquals(CompressionAlgorithm.ZSTD, textEntry.compression());
            assertTrue(textEntry.storedSize() < textEntry.originalSize());

            ObjectMetadata videoEntry = manifest.entries().get(1);
            assertEquals(CompressionAlgorithm.NONE, videoEntry.compression());
            assertEquals(3, videoEntry.chunkCount());

            // Selective extraction of all entries using objectOffset seek
            for (ObjectMetadata entry : manifest.entries()) {
                Path target = SafePathResolver.resolveExtractionTarget(extractDir, entry.relativePath());
                Files.createDirectories(target.getParent());
                byte[] objectKey = keyCtx.deriveObjectSubkey(entry.objectId());
                List<byte[]> readLeaves = new ArrayList<>();

                try (InputStream objIn = ContainerFileReader.openObjectStreamAt(vaultPath, entry.objectOffset());
                     OutputStream fileOut = Files.newOutputStream(target)) {
                    ObjectChunkReader.readObject(
                            objIn,
                            fileOut,
                            opened.prelude().header().chunkSizeBytes(),
                            entry.compression(),
                            entry.chunkCount(),
                            entry.originalSize(),
                            (idx, nonce, ctWithTag, plainLen) -> {
                                byte[] aad = ChunkAad.build(
                                        opened.prelude().header().formatMajor(),
                                        opened.prelude().header().formatMinor(),
                                        opened.prelude().header().containerId(),
                                        entry.objectId(),
                                        idx,
                                        plainLen,
                                        entry.compression()
                                );
                                return cipher.decrypt(objectKey, nonce, ctWithTag, aad);
                            },
                            frame -> readLeaves.add(ChunkLeafDigest.forChunk(
                                    entry.objectId(), frame.chunkIndex(), frame.ciphertext(), frame.authTag()))
                    );
                }

                byte[] computedRoot = entry.chunkCount() == 0
                        ? ChunkLeafDigest.forEmptyObject(entry.objectId())
                        : merkle.computeRoot(readLeaves);
                assertArrayEquals(entry.objectMerkleRoot(), computedRoot);
                assertArrayEquals(sourceFiles.get(entry.relativePath()), Files.readAllBytes(target));
            }

            // Flip 1 byte inside video chunk ciphertext on disk -> must fail GCM authentication
            byte[] rawVault = Files.readAllBytes(vaultPath);
            rawVault[(int) videoEntry.objectOffset() + ChunkFrame.HEADER_BYTES + 10] ^= 0x01;
            Path tamperedVault = tempDir.resolve("adulterado.rootl");
            Files.write(tamperedVault, rawVault);

            byte[] videoKey = keyCtx.deriveObjectSubkey(videoEntry.objectId());
            try (InputStream objIn = ContainerFileReader.openObjectStreamAt(tamperedVault, videoEntry.objectOffset())) {
                assertThrows(AuthenticationFailedException.class, () -> ObjectChunkReader.readObject(
                        objIn,
                        new ByteArrayOutputStream(),
                        opened.prelude().header().chunkSizeBytes(),
                        videoEntry.compression(),
                        videoEntry.chunkCount(),
                        videoEntry.originalSize(),
                        (idx, nonce, ctWithTag, plainLen) -> cipher.decrypt(
                                videoKey,
                                nonce,
                                ctWithTag,
                                ChunkAad.build(1, 0, containerId, videoEntry.objectId(),
                                        idx, plainLen, videoEntry.compression())
                        ),
                        null
                ));
            }
        }
    }
}
