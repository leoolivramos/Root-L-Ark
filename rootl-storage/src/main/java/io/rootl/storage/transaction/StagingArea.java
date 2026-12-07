package io.rootl.storage.transaction;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/** Temporary disk-backed staging area for streaming object chunks before assembling the final container. */
public final class StagingArea implements AutoCloseable {
    private static final int IO_BUFFER_BYTES = 64 * 1024;
    private final Path stagingFile;

    private StagingArea(Path stagingFile) {
        this.stagingFile = stagingFile;
    }

    public static StagingArea create(Path directory) throws IOException {
        Objects.requireNonNull(directory, "directory must not be null");
        Path absDir = directory.toAbsolutePath();
        Files.createDirectories(absDir);
        Path temp = Files.createTempFile(absDir, ".rootl-stage-", ".tmp");
        return new StagingArea(temp);
    }

    public OutputStream openWriteStream() throws IOException {
        return new BufferedOutputStream(Files.newOutputStream(stagingFile), IO_BUFFER_BYTES);
    }

    public InputStream openReadStream() throws IOException {
        return new BufferedInputStream(Files.newInputStream(stagingFile), IO_BUFFER_BYTES);
    }

    public long sizeBytes() throws IOException {
        return Files.size(stagingFile);
    }

    @Override
    public void close() throws IOException {
        Files.deleteIfExists(stagingFile);
    }
}
