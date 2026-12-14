package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.exceptions.ObjectNotFoundException;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.format.header.ContainerHeader;
import io.rootl.storage.transaction.SafePathResolver;
import io.rootl.storage.transaction.StagingArea;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Use case for removing one or more objects from a .rootl container and rebuilding the container atomically.
 */
public final class RemoveObjectsUseCase {
    private final ContainerCryptoSupport support;

    public RemoveObjectsUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public int remove(Path containerPath, char[] password, List<String> objectPaths) throws IOException {
        Objects.requireNonNull(objectPaths, "objectPaths must not be null");
        if (objectPaths.isEmpty()) {
            throw new IllegalArgumentException("At least one object path must be specified");
        }

        Set<String> targets = new HashSet<>();
        for (String raw : objectPaths) {
            targets.add(SafePathResolver.validateAndNormalizeRelativePath(raw));
        }

        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            Set<String> existingPaths = new HashSet<>();
            for (ObjectMetadata entry : vault.manifest().entries()) {
                existingPaths.add(entry.relativePath());
            }
            for (String target : targets) {
                if (!existingPaths.contains(target)) {
                    throw new ObjectNotFoundException("Object not found in container: " + target);
                }
            }

            ContainerHeader header = vault.file().prelude().header();
            Path parentDir = containerPath.toAbsolutePath().normalize().getParent();
            Path stagingDir = parentDir != null ? parentDir : Path.of(".");
            List<ObjectMetadata> remaining = new ArrayList<>();
            long relativeOffset = 0L;

            try (StagingArea staging = StagingArea.create(stagingDir)) {
                try (OutputStream stageOut = staging.openWriteStream()) {
                    for (ObjectMetadata entry : vault.manifest().entries()) {
                        if (targets.contains(entry.relativePath())) {
                            continue;
                        }
                        long copiedBytes = support.copyVerifiedObjectFrames(
                                containerPath, entry, header.chunkSizeBytes(), stageOut);
                        remaining.add(new ObjectMetadata(
                                entry.objectId(),
                                entry.relativePath(),
                                entry.mimeType(),
                                entry.originalSize(),
                                entry.storedSize(),
                                entry.createdAtEpochMs(),
                                entry.modifiedAtEpochMs(),
                                entry.compression(),
                                entry.chunkCount(),
                                relativeOffset,
                                entry.objectMerkleRoot()
                        ));
                        relativeOffset += copiedBytes;
                    }
                }

                long now = System.currentTimeMillis();
                support.finalizeAndWriteContainer(
                        containerPath,
                        header,
                        vault.file().prelude().keyEnvelope(),
                        vault.keyContext(),
                        vault.manifest().containerCreatedAtEpochMs(),
                        now,
                        remaining,
                        staging
                );
            }
            return targets.size();
        }
    }
}
