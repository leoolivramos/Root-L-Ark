package io.rootl.tests;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.fail;

import io.rootl.application.container.AddObjectsOptions;
import io.rootl.application.container.CompressionMode;
import io.rootl.application.container.ContainerCreationOptions;
import io.rootl.application.usecases.RootlVaultService;
import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.RootlException;
import io.rootl.format.header.ContainerFooter;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestCodec;
import io.rootl.format.manifest.ManifestEnvelope;
import io.rootl.format.parser.ChunkFrame;
import io.rootl.format.serializer.ContainerStreamCodec;
import io.rootl.storage.reader.ContainerFileReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Deterministic binary parser fuzzing across all .rootl format structures and container files,
 * guaranteeing controlled domain/IO exceptions without OOM or unchecked runtime crashes.
 */
class Phase6ParserFuzzingTest {
    @TempDir
    Path tempDir;

    @Test
    void fuzzesBinaryParsersAndMutatedContainersWithoutUnhandledExceptions() throws Exception {
        RootlVaultService service = new RootlVaultService();
        Path baseline = tempDir.resolve("baseline.rootl");
        char[] pw = "fuzz-baseline-pw".toCharArray();
        service.create(baseline, pw, new ContainerCreationOptions(
                ContainerLimits.MIN_KDF_MEMORY_KIB, 1, 1, ContainerLimits.MIN_CHUNK_SIZE_BYTES, false));
        Path sample = tempDir.resolve("sample.txt");
        Files.writeString(sample, "Sample payload for fuzzing baseline.".repeat(100), StandardCharsets.UTF_8);
        service.add(baseline, pw, List.of(sample), new AddObjectsOptions(CompressionMode.ZSTD, false, tempDir));
        byte[] validContainer = Files.readAllBytes(baseline);

        Random rng = new Random(20261214L);

        // 1. Fuzz standalone format parsers with random, truncated, and mutated inputs
        for (int i = 0; i < 400; i++) {
            int len = rng.nextInt(512);
            byte[] noise = new byte[len];
            rng.nextBytes(noise);

            assertControlled(() -> ContainerHeader.fromBytes(noise));
            assertControlled(() -> KeyEnvelope.fromBytes(noise));
            assertControlled(() -> ContainerFooter.fromBytes(noise));
            assertControlled(() -> ManifestCodec.deserialize(noise));
            assertControlled(() -> ManifestEnvelope.readFrom(new ByteArrayInputStream(noise)));
            assertControlled(() -> ChunkFrame.readFrom(
                    new ByteArrayInputStream(noise), 0, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES));
            assertControlled(() -> ContainerStreamCodec.readPrelude(new ByteArrayInputStream(noise)));
        }

        // 2. Fuzz valid container via random truncations and multi-byte mutations
        Path fuzzedFile = tempDir.resolve("fuzzed.rootl");
        for (int i = 0; i < 150; i++) {
            byte[] mutated;
            if (i % 3 == 0) {
                int cut = rng.nextInt(validContainer.length);
                mutated = Arrays.copyOf(validContainer, cut);
            } else {
                mutated = validContainer.clone();
                int flips = 1 + rng.nextInt(6);
                for (int f = 0; f < flips; f++) {
                    int pos = rng.nextInt(mutated.length);
                    mutated[pos] ^= (byte) (1 + rng.nextInt(255));
                }
            }
            Files.write(fuzzedFile, mutated);
            assertControlled(() -> {
                ContainerFileReader.openAndValidateStructure(fuzzedFile);
                service.verify(fuzzedFile, pw, true);
            });
        }
    }

    @FunctionalInterface
    private interface ThrowingAction {
        void run() throws Exception;
    }

    private static void assertControlled(ThrowingAction action) {
        assertDoesNotThrow(() -> {
            try {
                action.run();
            } catch (RootlException | IOException expected) {
                // Controlled domain or I/O rejection is the expected contract
            } catch (Throwable unexpected) {
                fail("Unexpected exception from parser under fuzzing: "
                        + unexpected.getClass().getName() + ": " + unexpected.getMessage(), unexpected);
            }
        });
    }
}
