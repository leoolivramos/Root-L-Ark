package io.rootl.application.container;

import java.nio.file.Path;
import java.util.Objects;

/** Opções de compressão, substituição e diretório-base para inclusão de objetos no cofre. */
public record AddObjectsOptions(
        CompressionMode compressionMode,
        boolean replaceExisting,
        Path baseDirectory
) {
    public AddObjectsOptions {
        Objects.requireNonNull(compressionMode, "compressionMode must not be null");
    }

    public static AddObjectsOptions defaults() {
        return new AddObjectsOptions(CompressionMode.AUTO, false, null);
    }
}
