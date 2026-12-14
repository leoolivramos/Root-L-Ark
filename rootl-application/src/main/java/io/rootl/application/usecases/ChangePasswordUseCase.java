package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Caso de uso para trocar a senha-mestra do contêiner: re-encapsula a mesma DEK sob um novo salt/KEK
 * Argon2id e reautentica o manifesto, mantendo a região dos objetos intacta sem re-cifrar os chunks.
 */
public final class ChangePasswordUseCase {
    private final ContainerCryptoSupport support;

    public ChangePasswordUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public void changePassword(
            Path containerPath,
            char[] currentPassword,
            char[] newPassword,
            PasswordChangeOptions options
    ) throws IOException {
        Objects.requireNonNull(options, "options must not be null");
        ContainerCryptoSupport.requireNonEmptyPassword(newPassword);

        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, currentPassword, true)) {
            ContainerHeader oldHeader = vault.file().prelude().header();
            int memKiB = options.kdfMemoryKiB() != null ? options.kdfMemoryKiB() : oldHeader.kdfMemoryKiB();
            int iterations = options.kdfIterations() != null ? options.kdfIterations() : oldHeader.kdfIterations();
            int parallelism = options.kdfParallelism() != null ? options.kdfParallelism() : oldHeader.kdfParallelism();

            byte[] newSalt = support.rng().randomSalt();
            ContainerHeader newHeader = new ContainerHeader(
                    oldHeader.formatMajor(),
                    oldHeader.formatMinor(),
                    oldHeader.flags(),
                    oldHeader.kdfAlgorithm(),
                    oldHeader.cipherAlgorithm(),
                    memKiB,
                    iterations,
                    parallelism,
                    oldHeader.chunkSizeBytes(),
                    newSalt,
                    oldHeader.containerId()
            );

            byte[] dek = null;
            byte[] newKek = null;
            try {
                dek = vault.keyContext().dekCopy();
                newKek = support.kdf().deriveKey(
                        newPassword,
                        newSalt,
                        newHeader.kdfMemoryKiB(),
                        newHeader.kdfIterations(),
                        newHeader.kdfParallelism(),
                        ContainerLimits.KEY_BYTES
                );
                KeyEnvelope newKeyEnvelope = support.wrapDekWithHeader(newKek, dek, newHeader);
                ManifestEnvelope newManifestEnvelope = support.sealManifest(newHeader, vault.keyContext(), vault.manifest());

                long objectRegionStart = vault.file().objectRegionStartOffset();
                long objectRegionLength = vault.file().footer().objectRegionLength();

                try (InputStream objectRegionIn = ContainerFileReader.openBoundedStreamAt(
                        containerPath, objectRegionStart, objectRegionLength)) {
                    TransactionalContainerWriter.writeAtomically(
                            containerPath,
                            newHeader,
                            newKeyEnvelope,
                            newManifestEnvelope,
                            objectRegionIn,
                            objectRegionLength,
                            vault.manifest().entries().size()
                    );
                }
            } finally {
                ContainerCryptoSupport.wipe(newKek);
                ContainerCryptoSupport.wipe(dek);
            }
        }
    }
}
