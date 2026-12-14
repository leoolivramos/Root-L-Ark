package io.rootl.application.usecases;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.ContainerCryptoSupport;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.ObjectAlreadyExistsException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.ObjectMetadata;
import io.rootl.format.header.ContainerHeader;
import io.rootl.storage.transaction.SafePathResolver;
import io.rootl.storage.transaction.StagingArea;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * Use case for adding files or recursive directories into an existing .rootl container,
 * optionally replacing existing paths, while preserving untouched objects via streaming frame copies.
 */
public final class AddObjectsUseCase {
    public record AddResult(int addedCount, int replacedCount, int totalObjects) {
    }

    private record PendingInput(String relativePath, Path sourceFile) {
    }

    private final ContainerCryptoSupport support;

    public AddObjectsUseCase(ContainerCryptoSupport support) {
        this.support = Objects.requireNonNull(support, "support must not be null");
    }

    public AddResult add(
            Path containerPath,
            char[] password,
            List<Path> inputs,
            AddObjectsOptions options
    ) throws IOException {
        Objects.requireNonNull(inputs, "inputs must not be null");
        Objects.requireNonNull(options, "options must not be null");
        if (inputs.isEmpty()) {
            throw new IllegalArgumentException("At least one input file or directory is required");
        }

        List<PendingInput> pendingInputs = collectPendingInputs(inputs, options.baseDirectory());
        if (pendingInputs.isEmpty()) {
            throw new IllegalArgumentException("No regular files found to add");
        }

        try (ContainerCryptoSupport.OpenedVault vault = support.openAuthenticated(containerPath, password, true)) {
            Map<String, PendingInput> incomingByPath = new LinkedHashMap<>();
            for (PendingInput item : pendingInputs) {
                incomingByPath.put(item.relativePath(), item);
            }

            Map<String, ObjectMetadata> existingByPath = new HashMap<>();
            for (ObjectMetadata entry : vault.manifest().entries()) {
                existingByPath.put(entry.relativePath(), entry);
            }

            int replacedCount = 0;
            for (String path : incomingByPath.keySet()) {
                if (existingByPath.containsKey(path)) {
                    if (!options.replaceExisting()) {
                        throw new ObjectAlreadyExistsException("Object already exists in container: " + path);
                    }
                    replacedCount++;
                }
            }
            int addedCount = incomingByPath.size() - replacedCount;
            int totalObjects = existingByPath.size() + addedCount;
            if (totalObjects > ContainerLimits.MAX_OBJECT_COUNT) {
                throw new SecurityLimitExceededException("Container object count limit exceeded: " + totalObjects);
            }

            ContainerHeader header = vault.file().prelude().header();
            Path stagingDir = stagingDirectoryFor(containerPath);
            List<ObjectMetadata> stagedEntries = new ArrayList<>(totalObjects);
            long relativeOffset = 0L;

            try (StagingArea staging = StagingArea.create(stagingDir)) {
                try (OutputStream stageOut = staging.openWriteStream()) {
                    for (ObjectMetadata existing : vault.manifest().entries()) {
                        if (incomingByPath.containsKey(existing.relativePath())) {
                            continue;
                        }
                        long copiedBytes = support.copyVerifiedObjectFrames(
                                containerPath, existing, header.chunkSizeBytes(), stageOut);
                        stagedEntries.add(withRelativeOffset(existing, relativeOffset));
                        relativeOffset += copiedBytes;
                    }

                    for (PendingInput incoming : pendingInputs) {
                        ContainerCryptoSupport.WrittenObject added = support.writeFileAsObject(
                                incoming.sourceFile(),
                                incoming.relativePath(),
                                options.compressionMode(),
                                header,
                                vault.keyContext(),
                                stageOut,
                                relativeOffset
                        );
                        stagedEntries.add(added.metadata());
                        relativeOffset += added.encodedBytes();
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
                        stagedEntries,
                        staging
                );
            }

            return new AddResult(addedCount, replacedCount, stagedEntries.size());
        }
    }

    private static ObjectMetadata withRelativeOffset(ObjectMetadata entry, long relativeOffset) {
        return new ObjectMetadata(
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
        );
    }

    private static Path stagingDirectoryFor(Path containerPath) {
        Path parent = containerPath.toAbsolutePath().normalize().getParent();
        return parent != null ? parent : Path.of(".");
    }

    private static List<PendingInput> collectPendingInputs(List<Path> inputs, Path baseDirectory)
            throws IOException {
        Path normalizedBase = baseDirectory != null ? baseDirectory.toAbsolutePath().normalize() : null;
        Map<String, Path> collected = new LinkedHashMap<>();

        for (Path rawInput : inputs) {
            Objects.requireNonNull(rawInput, "input path must not be null");
            Path input = rawInput.toAbsolutePath().normalize();
            if (!Files.exists(input)) {
                throw new NoSuchFileException(input.toString());
            }

            if (Files.isRegularFile(input)) {
                String rel = resolveRelativePathForFile(input, normalizedBase);
                addUnique(collected, rel, input);
            } else if (Files.isDirectory(input)) {
                Path dirBase = normalizedBase != null
                        ? normalizedBase
                        : (input.getParent() != null ? input.getParent() : input);
                List<Path> filesInDir;
                try (Stream<Path> walk = Files.walk(input)) {
                    filesInDir = walk.filter(Files::isRegularFile)
                            .sorted(Comparator.comparing(Path::toString))
                            .toList();
                }
                for (Path file : filesInDir) {
                    String rel = resolveRelativePathFromBase(file, dirBase);
                    addUnique(collected, rel, file);
                }
            } else {
                throw new IllegalArgumentException("Unsupported input path (not a regular file or directory): " + input);
            }
        }

        return collected.entrySet().stream()
                .map(e -> new PendingInput(e.getKey(), e.getValue()))
                .toList();
    }

    private static String resolveRelativePathForFile(Path file, Path normalizedBase) {
        if (normalizedBase != null) {
            return resolveRelativePathFromBase(file, normalizedBase);
        }
        Path name = file.getFileName();
        if (name == null) {
            throw new IllegalArgumentException("Cannot determine file name for: " + file);
        }
        return SafePathResolver.validateAndNormalizeRelativePath(name.toString());
    }

    private static String resolveRelativePathFromBase(Path file, Path base) {
        Path normalizedFile = file.toAbsolutePath().normalize();
        if (!normalizedFile.startsWith(base)) {
            throw new IllegalArgumentException(
                    "Input file '" + normalizedFile + "' is outside base directory '" + base + "'");
        }
        Path rel = base.relativize(normalizedFile);
        return SafePathResolver.validateAndNormalizeRelativePath(rel.toString());
    }

    private static void addUnique(Map<String, Path> collected, String relativePath, Path file) {
        Path existing = collected.putIfAbsent(relativePath, file);
        if (existing != null) {
            throw new IllegalArgumentException("Duplicate input relative path in batch: " + relativePath);
        }
    }
}
