package io.rootl.application.usecases;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.ContainerInfo;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectMetadata;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Fachada principal que expõe todos os casos de uso de aplicação para contêineres RootL Ark.
 */
public final class RootlVaultService {
    private final CreateContainerUseCase createUseCase;
    private final InspectContainerUseCase inspectUseCase;
    private final ListObjectsUseCase listUseCase;
    private final AddObjectsUseCase addUseCase;
    private final ExtractObjectsUseCase extractUseCase;
    private final RemoveObjectsUseCase removeUseCase;
    private final VerifyContainerUseCase verifyUseCase;
    private final ChangePasswordUseCase changePasswordUseCase;

    public RootlVaultService() {
        ContainerCryptoSupport support = new ContainerCryptoSupport();
        this.createUseCase = new CreateContainerUseCase(support);
        this.inspectUseCase = new InspectContainerUseCase(support);
        this.listUseCase = new ListObjectsUseCase(support);
        this.addUseCase = new AddObjectsUseCase(support);
        this.extractUseCase = new ExtractObjectsUseCase(support);
        this.removeUseCase = new RemoveObjectsUseCase(support);
        this.verifyUseCase = new VerifyContainerUseCase(support);
        this.changePasswordUseCase = new ChangePasswordUseCase(support);
    }

    public ContainerId create(Path containerPath, char[] password, ContainerCreationOptions options)
            throws IOException {
        return createUseCase.create(containerPath, password, options);
    }

    public ContainerInfo open(Path containerPath, char[] password) throws IOException {
        return inspectUseCase.openAndInspect(containerPath, password);
    }

    public ContainerInfo inspectPublic(Path containerPath) throws IOException {
        return inspectUseCase.inspectPublic(containerPath);
    }

    public List<ObjectMetadata> list(Path containerPath, char[] password) throws IOException {
        return listUseCase.list(containerPath, password);
    }

    public AddObjectsUseCase.AddResult add(
            Path containerPath,
            char[] password,
            List<Path> inputs,
            AddObjectsOptions options
    ) throws IOException {
        return addUseCase.add(containerPath, password, inputs, options);
    }

    public Path extract(
            Path containerPath,
            char[] password,
            String objectRelativePath,
            Path destination
    ) throws IOException {
        return extractUseCase.extractOne(containerPath, password, objectRelativePath, destination);
    }

    public int extractAll(Path containerPath, char[] password, Path destinationDir) throws IOException {
        return extractUseCase.extractAll(containerPath, password, destinationDir);
    }

    public int remove(Path containerPath, char[] password, List<String> objectPaths) throws IOException {
        return removeUseCase.remove(containerPath, password, objectPaths);
    }

    public VerificationReport verify(
            Path containerPath,
            char[] password,
            boolean fullCryptographicVerification
    ) throws IOException {
        return VerificationReport.fromIntegrityReport(
                verifyUseCase.verify(containerPath, password, fullCryptographicVerification));
    }

    public void changePassword(
            Path containerPath,
            char[] currentPassword,
            char[] newPassword,
            PasswordChangeOptions options
    ) throws IOException {
        changePasswordUseCase.changePassword(containerPath, currentPassword, newPassword, options);
    }
}
