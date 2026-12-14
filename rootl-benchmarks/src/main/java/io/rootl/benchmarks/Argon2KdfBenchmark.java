package io.rootl.benchmarks;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.crypto.kdf.Argon2KeyDerivation;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * Mede a latência da derivação de chave Argon2id sob os parâmetros padrão do RootL Ark v1 (64 MiB, 3 iterações).
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@Warmup(iterations = 1, time = 1)
@Measurement(iterations = 3, time = 1)
@Fork(1)
@State(Scope.Benchmark)
public class Argon2KdfBenchmark {
    @Param({"65536"})
    public int memoryKiB;

    @Param({"3"})
    public int iterations;

    private Argon2KeyDerivation kdf;
    private char[] password;
    private byte[] salt;

    @Setup
    public void setUp() {
        kdf = new Argon2KeyDerivation();
        password = "argon2-benchmark-password".toCharArray();
        salt = new byte[ContainerLimits.SALT_BYTES];
        for (int i = 0; i < salt.length; i++) {
            salt[i] = (byte) (i + 1);
        }
    }

    @Benchmark
    public byte[] deriveKekArgon2id() {
        return kdf.deriveKey(password, salt, memoryKiB, iterations,
                ContainerLimits.DEFAULT_KDF_PARALLELISM, ContainerLimits.KEY_BYTES);
    }
}
