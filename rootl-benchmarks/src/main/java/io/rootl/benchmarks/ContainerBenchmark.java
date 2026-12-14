package io.rootl.benchmarks;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.container.VerificationReport;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;

/**
 * End-to-end JMH benchmarks measuring streaming container creation/ingestion,
 * full cryptographic + Merkle verification, Merkle-only verification, and extraction.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@Warmup(iterations = 1, time = 1)
@Measurement(iterations = 3, time = 1)
@Fork(1)
@State(Scope.Benchmark)
public class ContainerBenchmark {
    @Param({"102400", "10485760", "104857600"})
    public long payloadBytes;

    @Param({"NONE"})
    public String compressionMode;

    private RootlVaultService service;
    private char[] password;
    private Path workDir;
    private Path sourceDir;
    private Path sourceFile;
    private Path readVault;
    private Path writeVault;
    private Path extractOut;
    private ContainerCreationOptions creationOptions;
    private AddObjectsOptions addOptions;

    @Setup(Level.Trial)
    public void setUp() throws IOException {
        service = new RootlVaultService();
        password = "benchmark-master-password".toCharArray();
        workDir = Files.createTempDirectory("rootl-jmh-");
        sourceDir = workDir.resolve("src");
        Files.createDirectories(sourceDir);
        sourceFile = sourceDir.resolve("payload.bin");
        writeVault = workDir.resolve("write.rootl");
        readVault = workDir.resolve("read.rootl");
        extractOut = workDir.resolve("extracted.bin");

        // Isolate streaming I/O/crypto throughput from Argon2id by using fast KDF cost;
        // Argon2id derivation cost is benchmarked separately in Argon2KdfBenchmark.
        creationOptions = new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                true
        );
        CompressionMode mode = CompressionMode.valueOf(compressionMode);
        addOptions = new AddObjectsOptions(mode, false, sourceDir);

        generateDeterministicFile(sourceFile, payloadBytes);
        service.create(readVault, password, creationOptions);
        service.add(readVault, password, List.of(sourceFile), addOptions);
    }

    @TearDown(Level.Trial)
    public void tearDown() throws IOException {
        if (workDir != null && Files.exists(workDir)) {
            try (Stream<Path> walk = Files.walk(workDir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException ignored) {
                    }
                });
            }
        }
    }

    @Benchmark
    public int writeAndAddContainer() throws IOException {
        service.create(writeVault, password, creationOptions);
        return service.add(writeVault, password, List.of(sourceFile), addOptions).totalObjects();
    }

    @Benchmark
    public boolean verifyContainerFull() throws IOException {
        VerificationReport report = service.verify(readVault, password, true);
        return report.valid();
    }

    @Benchmark
    public boolean verifyContainerMerkleOnly() throws IOException {
        VerificationReport report = service.verify(readVault, password, false);
        return report.valid();
    }

    @Benchmark
    public Path extractSingleObject() throws IOException {
        return service.extract(readVault, password, "payload.bin", extractOut);
    }

    private static void generateDeterministicFile(Path target, long totalBytes) throws IOException {
        Random rng = new Random(1337L);
        byte[] buf = new byte[64 * 1024];
        long remaining = totalBytes;
        try (OutputStream out = Files.newOutputStream(target)) {
            while (remaining > 0) {
                int toWrite = (int) Math.min(buf.length, remaining);
                rng.nextBytes(buf);
                out.write(buf, 0, toWrite);
                remaining -= toWrite;
            }
        }
    }
}
