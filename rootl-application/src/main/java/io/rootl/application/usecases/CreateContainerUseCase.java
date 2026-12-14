package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ContainerId;
import io.rootl.crypto.keymanagement.KeyContext;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ContainerManifest;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.storage.writer.TransactionalContainerWriter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/** Caso de uso para criar um contêiner `.rootl` vazio, criptografado e protegido pela senha-mestra. */
public final class CreateContainerUseCase {
    private final ContainerCryptoSupport support;

    public CreateContainerUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public ContainerId create(Path containerPath, char[] password, ContainerCreationOptions options)
            throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        Objects.requireNonNull(options, "options must not be null");
        ContainerCryptoSupport.requireNonEmptyPassword(password);

        if (Files.exists(containerPath) && !options.overwrite()) {
            throw new FileAlreadyExistsException("Container already exists: " + containerPath);
        }

        ContainerId containerId = ContainerId.random();
        byte[] salt = support.rng().randomSalt();
        ContainerHeader header = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                options.kdfMemoryKiB(),
                options.kdfIterations(),
                options.kdfParallelism(),
                options.chunkSizeBytes(),
                salt,
                containerId
        );

        byte[] dek = null;
        byte[] kek = null;
        try {
            dek = support.rng().randomDek();
            kek = support.kdf().deriveKey(
                    password,
                    salt,
                    header.kdfMemoryKiB(),
                    header.kdfIterations(),
                    header.kdfParallelism(),
                    ContainerLimits.KEY_BYTES
            );
            KeyEnvelope keyEnvelope = support.wrapDekWithHeader(kek, dek, header);

            try (KeyContext keyCtx = KeyContext.forContainer(dek, containerId, support.hkdf())) {
                long now = System.currentTimeMillis();
                byte[] emptyGlobalRoot = support.merkle().computeGlobalRoot(List.of());
                ContainerManifest manifest = new ContainerManifest(now, now, emptyGlobalRoot, List.of());
                ManifestEnvelope manifestEnvelope = support.sealManifest(header, keyCtx, manifest);

                TransactionalContainerWriter.writeAtomically(
                        containerPath,
                        header,
                        keyEnvelope,
                        manifestEnvelope,
                        InputStream.nullInputStream(),
                        0L,
                        0
                );
            }
            return containerId;
        } finally {
            ContainerCryptoSupport.wipe(kek);
            ContainerCryptoSupport.wipe(dek);
        }
    }
}
