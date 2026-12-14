package io.rootl.storage.transaction;

import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.nio.file.Path;
import java.util.Objects;

/** Resolve caminhos relativos armazenados com segurança para impedir ataques de *path traversal* durante a extração. */
public final class SafePathResolver {
    private SafePathResolver() {
    }

    public static String validateAndNormalizeRelativePath(String relativePath) {
        Objects.requireNonNull(relativePath, "relativePath must not be null");
        if (relativePath.isBlank() || relativePath.startsWith("/") || relativePath.startsWith("\\")
                || relativePath.contains("\0") || relativePath.matches("^[A-Za-z]:.*")) {
            throw new SecurityLimitExceededException("Unsafe relative path rejected: " + relativePath);
        }

        String posixNormalized = relativePath.replace('\\', '/');
        for (String segment : posixNormalized.split("/", -1)) {
            if (segment.isEmpty() || ".".equals(segment) || "..".equals(segment)) {
                throw new SecurityLimitExceededException("Invalid path segment in: " + relativePath);
            }
        }
        return posixNormalized;
    }

    public static Path resolveExtractionTarget(Path destinationRoot, String relativePath) {
        Objects.requireNonNull(destinationRoot, "destinationRoot must not be null");
        String posixNormalized = validateAndNormalizeRelativePath(relativePath);

        Path base = destinationRoot.toAbsolutePath().normalize();
        Path resolved = base.resolve(posixNormalized).normalize();
        if (!resolved.startsWith(base) || resolved.equals(base)) {
            throw new SecurityLimitExceededException("Path traversal attempt blocked: " + relativePath);
        }
        return resolved;
    }
}
