package io.rootl.storage.chunk;

import io.rootl.core.model.CompressionAlgorithm;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/** Define a compressão pré-cifragem conforme a extensão do arquivo, evitando desperdício de CPU em mídias já comprimidas. */
public final class CompressionPolicy {
    private static final Set<String> INCOMPRESSIBLE_EXTENSIONS = Set.of(
            "jpg", "jpeg", "png", "webp", "gif", "avif", "heic",
            "mp3", "aac", "ogg", "opus", "flac", "m4a",
            "mp4", "mkv", "mov", "avi", "webm",
            "zip", "7z", "rar", "gz", "bz2", "xz", "zst"
    );

    private CompressionPolicy() {
    }

    public static CompressionAlgorithm selectForPath(String relativePath) {
        Objects.requireNonNull(relativePath, "relativePath must not be null");
        int lastSlash = relativePath.lastIndexOf('/');
        String fileName = lastSlash >= 0 ? relativePath.substring(lastSlash + 1) : relativePath;
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return CompressionAlgorithm.ZSTD;
        }
        String ext = fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
        return INCOMPRESSIBLE_EXTENSIONS.contains(ext)
                ? CompressionAlgorithm.NONE
                : CompressionAlgorithm.ZSTD;
    }
}
