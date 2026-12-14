package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.crypto.encryption.ChunkAad;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.parser.ChunkFrame;
import io.rootl.integrity.verification.ContainerIntegrityReport;
import io.rootl.integrity.verification.ObjectIntegrityVerdict;
import io.rootl.integrity.verification.ObjectIntegrityVerifier;
import io.rootl.integrity.verification.ObjectIntegrityVerifier.ChunkContentVerifier;
import io.rootl.integrity.verification.ObjectIntegrityVerifier.ChunkRecord;
import io.rootl.integrity.verification.ObjectRegionLayoutValidator;
import io.rootl.integrity.verification.ObjectRegionLayoutValidator.ObjectSpan;
import io.rootl.storage.chunk.ZstdChunkCodec;
import io.rootl.storage.reader.ContainerFileReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Caso de uso para auditar o layout estrutural do contêiner, a raiz global de Merkle, as árvores de cada objeto
 * e a autenticação AES-256-GCM com limites de descompressão em todos os chunks.
 */
public final class VerifyContainerUseCase {
    private final ContainerCryptoSupport support;

    public VerifyContainerUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public ContainerIntegrityReport verify(
            Path containerPath,
            char[] password,
            boolean fullCryptographicVerification
    ) throws IOException {
        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, false)) {
            ContainerHeader header = vault.file().prelude().header();
            List<ObjectMetadata> entries = vault.manifest().entries();

            byte[] computedGlobalRoot = support.merkle().computeGlobalRoot(entries);
            boolean globalValid = MessageDigest.isEqual(computedGlobalRoot, vault.manifest().globalMerkleRoot());

            ObjectIntegrityVerifier verifier = new ObjectIntegrityVerifier(support.merkle());
            List<ObjectIntegrityVerdict> verdicts = new ArrayList<>(entries.size());
            List<ObjectSpan> spans = new ArrayList<>(entries.size());

            for (ObjectMetadata entry : entries) {
                ObjectIntegrityVerdict verdict = verifySingleEntry(
                        containerPath, header, vault.keyContext(), entry, verifier, fullCryptographicVerification);
                verdicts.add(verdict);
                spans.add(new ObjectSpan(
                        entry.objectId(),
                        entry.relativePath(),
                        entry.objectOffset(),
                        verdict.encodedBytes()
                ));
            }

            ObjectRegionLayoutValidator.ValidationResult layoutResult = ObjectRegionLayoutValidator.validate(
                    spans,
                    vault.file().objectRegionStartOffset(),
                    vault.file().footer().objectRegionLength(),
                    vault.file().footer().objectCount()
            );

            boolean allObjectsValid = verdicts.stream().allMatch(ObjectIntegrityVerdict::valid);
            boolean overallValid = globalValid && layoutResult.valid() && allObjectsValid;
            return new ContainerIntegrityReport(
                    overallValid,
                    globalValid,
                    layoutResult.valid(),
                    verdicts,
                    layoutResult.errors()
            );
        }
    }

    private ObjectIntegrityVerdict verifySingleEntry(
            Path containerPath,
            ContainerHeader header,
            io.rootl.crypto.keymanagement.KeyContext keyContext,
            ObjectMetadata entry,
            ObjectIntegrityVerifier verifier,
            boolean fullCryptographicVerification
    ) throws IOException {
        if (entry.chunkCount() == 0) {
            return verifier.verifyObject(entry, idx -> null, null);
        }

        byte[] objectKey = fullCryptographicVerification ? keyContext.deriveObjectSubkey(entry.objectId()) : null;
        try (InputStream objIn = ContainerFileReader.openObjectStreamAt(containerPath, entry.objectOffset())) {
            ChunkContentVerifier contentVerifier = fullCryptographicVerification
                    ? (idx, nonce, ctWithTag, plainLen) -> {
                        byte[] aad = ChunkAad.build(
                                header.formatMajor(),
                                header.formatMinor(),
                                header.containerId(),
                                entry.objectId(),
                                idx,
                                plainLen,
                                entry.compression()
                        );
                        byte[] payload = support.cipher().decrypt(objectKey, nonce, ctWithTag, aad);
                        byte[] plaintext = entry.compression() == CompressionAlgorithm.ZSTD
                                ? ZstdChunkCodec.decompress(payload, header.chunkSizeBytes())
                                : payload;
                        return plaintext.length;
                    }
                    : null;

            return verifier.verifyObject(
                    entry,
                    expectedIdx -> {
                        ChunkFrame frame = ChunkFrame.readFrom(objIn, expectedIdx, header.chunkSizeBytes());
                        return new ChunkRecord(
                                frame.chunkIndex(),
                                frame.plaintextLength(),
                                frame.nonce(),
                                frame.ciphertext(),
                                frame.authTag(),
                                frame.totalEncodedBytes()
                        );
                    },
                    contentVerifier
            );
        } finally {
            ContainerCryptoSupport.wipe(objectKey);
        }
    }
}
