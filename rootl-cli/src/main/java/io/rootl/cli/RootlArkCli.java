package io.rootl.cli;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.application.container.ContainerInfo;
import io.rootl.application.container.PasswordChangeOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.info.ApplicationMetadata;
import io.rootl.application.usecases.AddObjectsUseCase;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.RootlException;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.ui.RootlTui;
import io.rootl.ui.TerminalIo;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/** Adaptador de linha de comando (CLI) do RootL Ark para manipulação de contêineres `.rootl`. */
@Command(
        name = "rootl",
        mixinStandardHelpOptions = true,
        version = ApplicationMetadata.PRODUCT_NAME + " " + ApplicationMetadata.FORMAT_VERSION,
        description = "RootL Ark — Secure Multimedia Container (.rootl)",
        subcommands = {
                RootlArkCli.CreateCommand.class,
                RootlArkCli.OpenCommand.class,
                RootlArkCli.AddCommand.class,
                RootlArkCli.ListCommand.class,
                RootlArkCli.InfoCommand.class,
                RootlArkCli.ExtractCommand.class,
                RootlArkCli.ExtractAllCommand.class,
                RootlArkCli.RemoveCommand.class,
                RootlArkCli.VerifyCommand.class,
                RootlArkCli.PasswordCommand.class,
                RootlArkCli.UiCommand.class,
                CommandLine.HelpCommand.class
        }
)
public final class RootlArkCli implements Callable<Integer> {
    static final int EXIT_SUCCESS = 0;
    static final int EXIT_OPERATIONAL_ERROR = 1;
    static final int EXIT_SECURITY_OR_INTEGRITY_ERROR = 3;

    private static final HexFormat HEX = HexFormat.of();

    @Spec
    CommandSpec spec;

    private final RootlVaultService vaultService;

    public RootlArkCli() {
        this(new RootlVaultService());
    }

    public RootlArkCli(RootlVaultService vaultService) {
        this.vaultService = Objects.requireNonNull(vaultService, "vaultService must not be null");
    }

    @Override
    public Integer call() {
        spec.commandLine().usage(spec.commandLine().getOut());
        return EXIT_SUCCESS;
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new RootlArkCli()).execute(args);
        System.exit(exitCode);
    }

    static int executeWithHandling(CommandSpec spec, ThrowingTask task) {
        PrintWriter err = spec.commandLine().getErr();
        try {
            return task.run();
        } catch (RootlException ex) {
            err.printf("Error [%s]: %s%n", ex.getClass().getSimpleName(), ex.getMessage());
            return EXIT_SECURITY_OR_INTEGRITY_ERROR;
        } catch (IOException | IllegalArgumentException | IllegalStateException ex) {
            err.printf("Error: %s%n", ex.getMessage());
            return EXIT_OPERATIONAL_ERROR;
        }
    }

    @FunctionalInterface
    interface ThrowingTask {
        int run() throws IOException;
    }

    @Command(name = "create", description = "Create a new .rootl container")
    static final class CreateCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Option(names = "--memory-kib", defaultValue = "" + ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                description = "Argon2id memory cost in KiB (default: ${DEFAULT-VALUE})")
        int memoryKiB;

        @Option(names = "--iterations", defaultValue = "" + ContainerLimits.DEFAULT_KDF_ITERATIONS,
                description = "Argon2id iterations (default: ${DEFAULT-VALUE})")
        int iterations;

        @Option(names = "--parallelism", defaultValue = "" + ContainerLimits.DEFAULT_KDF_PARALLELISM,
                description = "Argon2id parallelism (default: ${DEFAULT-VALUE})")
        int parallelism;

        @Option(names = "--chunk-size", defaultValue = "" + ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                description = "Chunk size in bytes (default: ${DEFAULT-VALUE})")
        int chunkSizeBytes;

        @Option(names = "--force", description = "Overwrite existing container file if present")
        boolean force;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", true);
                    ContainerCreationOptions options = new ContainerCreationOptions(
                            memoryKiB, iterations, parallelism, chunkSizeBytes, force);
                    ContainerId id = parent.vaultService.create(container, password, options);
                    spec.commandLine().getOut().printf("Created container %s (ID: %s)%n",
                            container, id.value());
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "open", description = "Authenticate and open an existing .rootl container")
    static final class OpenCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    ContainerInfo info = parent.vaultService.open(container, password);
                    PrintWriter out = spec.commandLine().getOut();
                    out.printf("Authenticated container %s (ID: %s, v%d.%d)%n",
                            container, info.containerId().value(), info.formatMajor(), info.formatMinor());
                    out.printf("Objects: %d | Original: %d bytes | Stored: %d bytes%n",
                            info.authenticatedSummary().objectCount(),
                            info.authenticatedSummary().totalOriginalSizeBytes(),
                            info.authenticatedSummary().totalStoredSizeBytes());
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "add", description = "Add files or directories to a .rootl container")
    static final class AddCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Parameters(index = "1..*", description = "Files or directories to add")
        List<Path> inputs;

        @Option(names = "--compression", defaultValue = "AUTO",
                description = "Compression mode: ${COMPLETION-CANDIDATES} (default: ${DEFAULT-VALUE})")
        CompressionMode compressionMode;

        @Option(names = "--replace", description = "Replace existing objects with matching relative paths")
        boolean replace;

        @Option(names = "--base-dir", description = "Base directory for computing stored relative paths")
        Path baseDirectory;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    AddObjectsUseCase.AddResult result = parent.vaultService.add(
                            container,
                            password,
                            inputs,
                            new AddObjectsOptions(compressionMode, replace, baseDirectory)
                    );
                    spec.commandLine().getOut().printf(
                            "Updated %s: added=%d, replaced=%d, totalObjects=%d%n",
                            container, result.addedCount(), result.replacedCount(), result.totalObjects());
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "list", description = "List encrypted objects stored in a .rootl container")
    static final class ListCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    List<ObjectMetadata> entries = parent.vaultService.list(container, password);
                    PrintWriter out = spec.commandLine().getOut();
                    if (entries.isEmpty()) {
                        out.println("(empty container)");
                        return EXIT_SUCCESS;
                    }
                    out.printf("%-12s %-12s %-6s %-6s %s%n",
                            "ORIGINAL", "STORED", "COMP", "CHUNKS", "PATH");
                    for (ObjectMetadata entry : entries) {
                        out.printf("%-12d %-12d %-6s %-6d %s%n",
                                entry.originalSize(),
                                entry.storedSize(),
                                entry.compression().name(),
                                entry.chunkCount(),
                                entry.relativePath());
                    }
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "info", description = "Inspect container header and summary information")
    static final class InfoCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Option(names = "--public-only", description = "Inspect only public header/footer without authenticating")
        boolean publicOnly;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                ContainerInfo info;
                if (publicOnly) {
                    info = parent.vaultService.inspectPublic(container);
                } else {
                    char[] password = null;
                    try {
                        password = passwordOptions.resolvePassword("Master password", false);
                        info = parent.vaultService.open(container, password);
                    } finally {
                        ContainerCryptoSupport.wipe(password);
                    }
                }
                PrintWriter out = spec.commandLine().getOut();
                out.printf("Container ID   : %s%n", info.containerId().value());
                out.printf("Format Version : %d.%d%n", info.formatMajor(), info.formatMinor());
                out.printf("Argon2id Params: memory=%d KiB, iterations=%d, parallelism=%d%n",
                        info.kdfMemoryKiB(), info.kdfIterations(), info.kdfParallelism());
                out.printf("Chunk Size     : %d bytes%n", info.chunkSizeBytes());
                out.printf("File Size      : %d bytes%n", info.fileSizeBytes());
                out.printf("Object Count   : %d (footer)%n", info.footerObjectCount());
                out.printf("Object Region  : %d bytes%n", info.objectRegionLength());
                if (info.authenticatedSummary() != null) {
                    ContainerInfo.AuthenticatedSummary auth = info.authenticatedSummary();
                    out.printf("Created At     : %s%n", Instant.ofEpochMilli(auth.createdAtEpochMs()));
                    out.printf("Updated At     : %s%n", Instant.ofEpochMilli(auth.updatedAtEpochMs()));
                    out.printf("Total Original : %d bytes%n", auth.totalOriginalSizeBytes());
                    out.printf("Total Stored   : %d bytes%n", auth.totalStoredSizeBytes());
                    out.printf("Global Merkle  : %s%n", HEX.formatHex(auth.globalMerkleRoot()));
                }
                return EXIT_SUCCESS;
            });
        }
    }

    @Command(name = "extract", description = "Extract an individual object from a .rootl container")
    static final class ExtractCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Parameters(index = "1", description = "Object path inside the container")
        String objectPath;

        @Option(names = "--out", description = "Destination file or directory path")
        Path destination;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    Path written = parent.vaultService.extract(container, password, objectPath, destination);
                    spec.commandLine().getOut().printf("Extracted '%s' -> %s%n", objectPath, written);
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "extract-all", description = "Extract all objects into a destination directory")
    static final class ExtractAllCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Parameters(index = "1", description = "Destination directory")
        Path destination;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    int count = parent.vaultService.extractAll(container, password, destination);
                    spec.commandLine().getOut().printf("Extracted %d object(s) into %s%n", count, destination);
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "remove", description = "Remove one or more objects from a .rootl container")
    static final class RemoveCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Parameters(index = "1..*", description = "Object paths inside the container to remove")
        List<String> objectPaths;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    int removed = parent.vaultService.remove(container, password, objectPaths);
                    spec.commandLine().getOut().printf("Removed %d object(s) from %s%n", removed, container);
                    return EXIT_SUCCESS;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(name = "verify", description = "Verify container structural, cryptographic, and Merkle integrity")
    static final class VerifyCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", description = "Path to the .rootl container file")
        Path container;

        @Option(names = "--merkle-only",
                description = "Verify structure, layout, and Merkle roots without decrypting every chunk")
        boolean merkleOnly;

        @Mixin
        PasswordOptions passwordOptions;

        @Override
        public Integer call() {
            return executeWithHandling(spec, () -> {
                char[] password = null;
                try {
                    password = passwordOptions.resolvePassword("Master password", false);
                    VerificationReport report = parent.vaultService.verify(
                            container, password, !merkleOnly);
                    PrintWriter out = spec.commandLine().getOut();
                    PrintWriter err = spec.commandLine().getErr();
                    if (report.valid()) {
                        out.printf("OK: %s verified (%d object(s), globalMerkleValid=%s, layoutValid=%s)%n",
                                container, report.objectResults().size(),
                                report.globalMerkleValid(), report.layoutValid());
                        return EXIT_SUCCESS;
                    }
                    err.printf("INTEGRITY FAILURE in %s (globalMerkleValid=%s, layoutValid=%s)%n",
                            container, report.globalMerkleValid(), report.layoutValid());
                    for (String layoutErr : report.layoutErrors()) {
                        err.printf("  [LAYOUT] %s%n", layoutErr);
                    }
                    for (VerificationReport.ObjectResult v : report.failedObjects()) {
                        err.printf("  [OBJECT] %s (chunk=%s): %s%n",
                                v.relativePath(), v.failedChunkIndex(), v.failureReason());
                    }
                    return EXIT_SECURITY_OR_INTEGRITY_ERROR;
                } finally {
                    ContainerCryptoSupport.wipe(password);
                }
            });
        }
    }

    @Command(
            name = "password",
            description = "Manage container master password",
            subcommands = {PasswordCommand.ChangeCommand.class}
    )
    static final class PasswordCommand implements Callable<Integer> {
        @Spec
        CommandSpec spec;

        @Override
        public Integer call() {
            spec.commandLine().usage(spec.commandLine().getOut());
            return EXIT_SUCCESS;
        }

        @Command(name = "change", description = "Change container master password (re-wrap DEK)")
        static final class ChangeCommand implements Callable<Integer> {
            @Spec
            CommandSpec spec;

            @picocli.CommandLine.ParentCommand
            PasswordCommand passwordCommand;

            @Parameters(index = "0", description = "Path to the .rootl container file")
            Path container;

            @Mixin
            PasswordOptions currentPasswordOptions;

            @Option(names = "--new-password-file",
                    description = "Read new master password from a UTF-8 file (first line)")
            Path newPasswordFile;

            @Option(names = "--new-password-env",
                    description = "Read new master password from the named environment variable")
            String newPasswordEnv;

            @Option(names = "--memory-kib", description = "Optional new Argon2id memory cost in KiB")
            Integer memoryKiB;

            @Option(names = "--iterations", description = "Optional new Argon2id iterations")
            Integer iterations;

            @Option(names = "--parallelism", description = "Optional new Argon2id parallelism")
            Integer parallelism;

            @Override
            public Integer call() {
                return executeWithHandling(spec, () -> {
                    RootlArkCli root = (RootlArkCli) passwordCommand.spec.parent().userObject();
                    char[] currentPw = null;
                    char[] newPw = null;
                    try {
                        currentPw = currentPasswordOptions.resolvePassword("Current master password", false);
                        newPw = resolveNewPassword();
                        PasswordChangeOptions options = new PasswordChangeOptions(
                                memoryKiB, iterations, parallelism);
                        root.vaultService.changePassword(container, currentPw, newPw, options);
                        spec.commandLine().getOut().printf("Master password updated for %s%n", container);
                        return EXIT_SUCCESS;
                    } finally {
                        ContainerCryptoSupport.wipe(currentPw);
                        ContainerCryptoSupport.wipe(newPw);
                    }
                });
            }

            private char[] resolveNewPassword() throws IOException {
                if (newPasswordFile != null && newPasswordEnv != null) {
                    throw new IllegalArgumentException(
                            "Specify at most one of --new-password-file or --new-password-env");
                }
                if (newPasswordFile != null) {
                    return PasswordOptions.readFirstLineFromFile(newPasswordFile);
                }
                if (newPasswordEnv != null) {
                    return PasswordOptions.readFromEnv(newPasswordEnv);
                }
                return PasswordOptions.readInteractive("New master password", true);
            }
        }
    }

    @Command(name = "ui", description = "Abrir interface interativa guiada no terminal (TUI)")
    static final class UiCommand implements Callable<Integer> {
        @picocli.CommandLine.ParentCommand
        RootlArkCli parent;

        @Parameters(index = "0", arity = "0..1", description = "Arquivo .rootl opcional para selecionar inicialmente")
        Path container;

        @Override
        public Integer call() {
            return new RootlTui(parent.vaultService, TerminalIo.system()).run(container);
        }
    }
}
