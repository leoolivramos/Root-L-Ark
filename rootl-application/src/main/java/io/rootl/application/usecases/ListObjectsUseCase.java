package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.model.ObjectMetadata;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/** Use case for listing authenticated object entries stored inside a .rootl container. */
public final class ListObjectsUseCase {
    private final ContainerCryptoSupport support;

    public ListObjectsUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public List<ObjectMetadata> list(Path containerPath, char[] password) throws IOException {
        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            return vault.manifest().entries().stream()
                    .sorted(Comparator.comparing(ObjectMetadata::relativePath))
                    .toList();
        }
    }
}
