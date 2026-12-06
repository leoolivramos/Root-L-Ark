package io.rootl.benchmarks;

import io.rootl.core.domain.ContainerLimits;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.State;

/** Baseline JMH benchmark scaffold for Phase 6 performance evaluation. */
@State(Scope.Benchmark)
public class ContainerBenchmark {
    @Benchmark
    public int defaultChunkSizeBaseline() {
        return ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES;
    }
}
