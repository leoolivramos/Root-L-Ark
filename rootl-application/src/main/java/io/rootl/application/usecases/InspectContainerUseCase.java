package io.rootl.application.usecases;

import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.ContainerInfo;
import io.rootl.storage.reader.ContainerFileReader;
import io.rootl.storage.reader.ContainerFileReader.OpenedContainerFile;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Objects;

/** Use cases for authenticating/opening a container and inspecting public or authenticated metadata. */
public final class InspectContainerUseCase {
    private final ContainerCryptoSupport support;

    public InspectContainerUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public ContainerInfo inspectPublic(Path containerPath) throws IOException {
        Objects.requireNonNull(containerPath, "containerPath must not be null");
        OpenedContainerFile opened = ContainerFileReader.openAndValidateStructure(containerPath);
        return ContainerCryptoSupport.toContainerInfo(opened, null);
    }

    public ContainerInfo openAndInspect(Path containerPath, char[] password) throws IOException {
        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            return ContainerCryptoSupport.toContainerInfo(vault.file(), vault.manifest());
        }
    }
}
