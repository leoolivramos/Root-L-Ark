package io.rootl.application.container;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.CorruptedContainerException;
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
import io.rootl.storage.chunk.ObjectChunkWriter;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.reader.ContainerFileReader.OpenedContainerFile;
import io.rootl.storage.transaction.StagingArea;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Centraliza autenticação, abertura e selagem de manifesto, cópia verificada de frames
 * e montagem em streaming para os casos de uso da camada de aplicação.
 */
public final class ContainerCryptoSupport {
    private static final String DEFAULT_MIME = "application/octet-stream";

    private final CryptoRandom rng;
    private final Argon2KeyDerivation kdf;
    private final AesGcmCipher cipher;
    private final KeyWrapService keyWrap;
    private final HkdfSha256 hkdf;
    private final Sha256MerkleTree merkle;

    public ContainerCryptoSupport() {
        this.rng = new CryptoRandom();
        this.kdf = new Argon2KeyDerivation();
        this.cipher = new AesGcmCipher();
        this.keyWrap = new KeyWrapService(cipher);
        this.hkdf = new HkdfSha256();
        this.merkle = new Sha256MerkleTree();
    }

    public record OpenedVault(
            OpenedContainerFile file,
            ContainerManifest manifest,
            KeyContext keyContext
    ) implements AutoCloseable {
        @Override
        public void close() {
            keyContext.close();
        }
    }

    public CryptoRandom rng() {
        return rng;
    }

    public Argon2KeyDerivation kdf() {
        return kdf;
    }

    public AesGcmCipher cipher() {
        return cipher;
    }

    public KeyWrapService keyWrap() {
        return keyWrap;
    }

    public HkdfSha256 hkdf() {
        return hkdf;
    }

    public Sha256MerkleTree merkle() {
        return merkle;
    }

    public OpenedVault openAuthenticated(
            Path containerPath,
            char[] password,
            boolean verifyGlobalMerkleRoot
    ) throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        requireNonEmptyPassword(password);

        OpenedContainerFile opened = ContainerFileReader.openAndValidateStructure(containerPath);
        ContainerHeader header = opened.prelude().header();
        byte[] kek = null;
        byte[] dek = null;
        KeyContext keyCtx = null;
        try {
            kek = kdf.deriveKey(
                    password,
                    header.salt(),
                    header.kdfMemoryKiB(),
                    header.kdfIterations(),
                    header.kdfParallelism(),
                    ContainerLimits.KEY_BYTES
            );
            dek = keyWrap.unwrapDek(
                    kek,
                    opened.prelude().keyEnvelope().toWrappedKey(),
                    header.toBytes()
            );
            keyCtx = KeyContext.forContainer(dek, header.containerId(), hkdf);

            byte[] manifestKey = keyCtx.manifestKeyCopy();
            byte[] manifestPlain;
            try {
                ManifestEnvelope env = opened.prelude().manifestEnvelope();
                manifestPlain = cipher.decrypt(
                        manifestKey,
                        env.manifestNonce(),
                        env.ciphertextWithTag(),
                        env.buildAad(header)
                );
            } finally {
                wipe(manifestKey);
            }

            ContainerManifest manifest = ManifestCodec.deserialize(manifestPlain);
            if (opened.footer().objectCount() != manifest.entries().size()) {
                throw new CorruptedContainerException("Footer objectCount (" + opened.footer().objectCount()
                        + ") does not match manifest entries (" + manifest.entries().size() + ")");
            }
            if (verifyGlobalMerkleRoot) {
                byte[] expectedGlobal = merkle.computeGlobalRoot(manifest.entries());
                if (!MessageDigest.isEqual(expectedGlobal, manifest.globalMerkleRoot())) {
                    throw new CorruptedContainerException("Manifest globalMerkleRoot verification failed");
                }
            }
            OpenedVault vault = new OpenedVault(opened, manifest, keyCtx);
            keyCtx = null;
            return vault;
        } finally {
            wipe(kek);
            wipe(dek);
            if (keyCtx != null) {
                keyCtx.close();
            }
        }
    }

    public KeyEnvelope wrapDekWithHeader(byte[] kek, byte[] dek, ContainerHeader header) {
        WrappedKey wrapped = keyWrap.wrapDek(kek, dek, rng.randomNonce(), header.toBytes());
        return KeyEnvelope.fromWrappedKey(wrapped);
    }

    public ManifestEnvelope sealManifest(ContainerHeader header, KeyContext keyContext, ContainerManifest manifest) {
        byte[] plain = ManifestCodec.serialize(manifest);
        byte[] nonce = rng.randomNonce();
        byte[] aad = ManifestEnvelope.buildAad(header, ManifestEnvelope.MANIFEST_VERSION_1, 0, plain.length);
        byte[] manifestKey = keyContext.manifestKeyCopy();
        try {
            byte[] sealed = cipher.encrypt(manifestKey, nonce, plain, aad);
            return new ManifestEnvelope(
                    ManifestEnvelope.MANIFEST_VERSION_1,
                    0,
                    nonce,
                    Arrays.copyOfRange(sealed, 0, plain.length),
                    Arrays.copyOfRange(sealed, plain.length, sealed.length)
            );
        } finally {
            wipe(manifestKey);
        }
    }

    public void finalizeAndWriteContainer(
            Path targetPath,
            ContainerHeader header,
            KeyEnvelope keyEnvelope,
            KeyContext keyContext,
            long createdAtEpochMs,
            long updatedAtEpochMs,
            List<ObjectMetadata> relativeOffsetEntries,
            StagingArea staging
    ) throws IOException {
        byte[] globalRoot = merkle.computeGlobalRoot(relativeOffsetEntries);

        ContainerManifest draftManifest = new ContainerManifest(
                createdAtEpochMs, updatedAtEpochMs, globalRoot, relativeOffsetEntries);
        byte[] draftPlain = ManifestCodec.serialize(draftManifest);
        int manifestEncodedLen = ManifestEnvelope.HEADER_BYTES
                + draftPlain.length
                + ContainerLimits.GCM_TAG_BYTES;
        long objectRegionStart = (long) FormatConstants.HEADER_BYTES
                + FormatConstants.KEY_ENVELOPE_BYTES
                + manifestEncodedLen;

        List<ObjectMetadata> finalizedEntries = relativeOffsetEntries.stream()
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

        ContainerManifest finalManifest = new ContainerManifest(
                createdAtEpochMs, updatedAtEpochMs, globalRoot, finalizedEntries);
        ManifestEnvelope manifestEnvelope = sealManifest(header, keyContext, finalManifest);

        try (InputStream stageIn = staging.openReadStream()) {
            TransactionalContainerWriter.writeAtomically(
                    targetPath,
                    header,
                    keyEnvelope,
                    manifestEnvelope,
                    stageIn,
                    staging.sizeBytes(),
                    finalizedEntries.size()
            );
        }
    }

    public record WrittenObject(ObjectMetadata metadata, long encodedBytes) {
    }

    public WrittenObject writeFileAsObject(
            Path sourceFile,
            String normalizedRelativePath,
            CompressionMode compressionMode,
            ContainerHeader header,
            KeyContext keyContext,
            OutputStream stageOut,
            long relativeOffset
    ) throws IOException {
        ObjectId objectId = ObjectId.random();
        CompressionAlgorithm compression = switch (compressionMode) {
            case AUTO -> CompressionPolicy.selectForPath(normalizedRelativePath);
            case NONE -> CompressionAlgorithm.NONE;
            case ZSTD -> CompressionAlgorithm.ZSTD;
        };
        byte[] objectKey = keyContext.deriveObjectSubkey(objectId);
        byte[] noncePrefix = rng.randomNoncePrefix();
        List<byte[]> leafDigests = new ArrayList<>();
        try {
            ObjectChunkWriter.WriteResult writeResult;
            try (InputStream fileIn = Files.newInputStream(sourceFile)) {
                writeResult = ObjectChunkWriter.writeObject(
                        fileIn,
                        stageOut,
                        header.chunkSizeBytes(),
                        compression,
                        (idx, payload) -> {
                            byte[] nonce = ChunkNonce.forChunk(noncePrefix, idx);
                            byte[] aad = ChunkAad.build(
                                    header.formatMajor(),
                                    header.formatMinor(),
                                    header.containerId(),
                                    objectId,
                                    idx,
                                    payload.length,
                                    compression
                            );
                            byte[] sealed = cipher.encrypt(objectKey, nonce, payload, aad);
                            byte[] ct = Arrays.copyOfRange(sealed, 0, payload.length);
                            byte[] tag = Arrays.copyOfRange(sealed, payload.length, sealed.length);
                            return new ChunkFrame(idx, payload.length, nonce, ct, tag);
                        },
                        frame -> leafDigests.add(ChunkLeafDigest.forChunk(
                                objectId, frame.chunkIndex(), frame.ciphertext(), frame.authTag()))
                );
            }

            byte[] objectRoot = writeResult.chunkCount() == 0
                    ? ChunkLeafDigest.forEmptyObject(objectId)
                    : merkle.computeRoot(leafDigests);

            BasicFileAttributes attrs = Files.readAttributes(sourceFile, BasicFileAttributes.class);
            long createdMs = attrs.creationTime() != null ? attrs.creationTime().toMillis() : 0L;
            long modifiedMs = attrs.lastModifiedTime() != null ? attrs.lastModifiedTime().toMillis() : 0L;
            String mimeType = detectMimeType(sourceFile);

            ObjectMetadata metadata = new ObjectMetadata(
                    objectId,
                    normalizedRelativePath,
                    mimeType,
                    writeResult.originalSize(),
                    writeResult.storedSize(),
                    createdMs,
                    modifiedMs,
                    compression,
                    writeResult.chunkCount(),
                    relativeOffset,
                    objectRoot
            );
            return new WrittenObject(metadata, writeResult.encodedBytes());
        } finally {
            wipe(objectKey);
        }
    }

    public long copyVerifiedObjectFrames(
            Path sourceContainer,
            ObjectMetadata entry,
            int maxChunkSizeBytes,
            OutputStream stageOut
    ) throws IOException {
        if (entry.chunkCount() == 0) {
            byte[] expectedEmpty = ChunkLeafDigest.forEmptyObject(entry.objectId());
            if (!MessageDigest.isEqual(expectedEmpty, entry.objectMerkleRoot())) {
                throw new CorruptedContainerException(
                        "Empty object Merkle mismatch while copying: " + entry.relativePath());
            }
            return 0L;
        }

        long encodedBytes = 0L;
        List<byte[]> leafDigests = new ArrayList<>(entry.chunkCount());
        try (InputStream in = ContainerFileReader.openObjectStreamAt(sourceContainer, entry.objectOffset())) {
            for (int i = 0; i < entry.chunkCount(); i++) {
                ChunkFrame frame = ChunkFrame.readFrom(in, i, maxChunkSizeBytes);
                leafDigests.add(ChunkLeafDigest.forChunk(
                        entry.objectId(), frame.chunkIndex(), frame.ciphertext(), frame.authTag()));
                frame.writeTo(stageOut);
                encodedBytes += frame.totalEncodedBytes();
            }
        }
        byte[] computedRoot = merkle.computeRoot(leafDigests);
        if (!MessageDigest.isEqual(computedRoot, entry.objectMerkleRoot())) {
            throw new CorruptedContainerException(
                    "Object Merkle mismatch while preserving existing object: " + entry.relativePath());
        }
        return encodedBytes;
    }

    public static ContainerInfo toContainerInfo(
            OpenedContainerFile opened,
            ContainerManifest optionalManifest
    ) {
        ContainerHeader header = opened.prelude().header();
        ContainerInfo.AuthenticatedSummary summary = null;
        if (optionalManifest != null) {
            long totalOrig = 0L;
            long totalStored = 0L;
            for (ObjectMetadata entry : optionalManifest.entries()) {
                totalOrig += entry.originalSize();
                totalStored += entry.storedSize();
            }
            summary = new ContainerInfo.AuthenticatedSummary(
                    optionalManifest.containerCreatedAtEpochMs(),
                    optionalManifest.containerUpdatedAtEpochMs(),
                    optionalManifest.globalMerkleRoot(),
                    optionalManifest.entries().size(),
                    totalOrig,
                    totalStored
            );
        }
        return new ContainerInfo(
                header.formatMajor(),
                header.formatMinor(),
                header.containerId(),
                header.kdfMemoryKiB(),
                header.kdfIterations(),
                header.kdfParallelism(),
                header.chunkSizeBytes(),
                opened.fileSizeBytes(),
                opened.footer().objectCount(),
                opened.prelude().manifestEnvelope().totalEncodedBytes(),
                opened.footer().objectRegionLength(),
                summary
        );
    }

    public static void requireNonEmptyPassword(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Master password must not be empty");
        }
    }

    public static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static void wipe(char[] chars) {
        if (chars != null) {
            Arrays.fill(chars, '\0');
        }
    }

    private static String detectMimeType(Path file) {
        try {
            String probed = Files.probeContentType(file);
            if (probed == null || probed.isBlank()) {
                return DEFAULT_MIME;
            }
            if (probed.getBytes(StandardCharsets.UTF_8).length > ContainerLimits.MAX_MIME_TYPE_BYTES) {
                return DEFAULT_MIME;
            }
            return probed;
        } catch (IOException ex) {
            return DEFAULT_MIME;
        }
    }
}
