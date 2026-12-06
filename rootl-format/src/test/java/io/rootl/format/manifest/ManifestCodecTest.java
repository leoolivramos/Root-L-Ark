package io.rootl.format.manifest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.Test;

class ManifestCodecTest {
    @Test
    void roundTripsEmptyAndPopulatedManifests() {
        byte[] root = new byte[ContainerLimits.SHA256_BYTES];
        root[0] = 0x11;
        ContainerManifest empty = new ContainerManifest(1000L, 2000L, root, List.of());
        assertEquals(empty, ManifestCodec.deserialize(ManifestCodec.serialize(empty)));

        ObjectMetadata entry1 = new ObjectMetadata(
                ObjectId.random(),
                "docs/relatorio.pdf",
                "application/pdf",
                12_345L,
                9_000L,
                1000L,
                1500L,
                CompressionAlgorithm.ZSTD,
                1,
                192L,
                root
        );
        ContainerManifest populated = new ContainerManifest(1000L, 2000L, root, List.of(entry1));
        assertEquals(populated, ManifestCodec.deserialize(ManifestCodec.serialize(populated)));
    }

    @Test
    void rejectsDuplicatePathsAndIds() {
        byte[] root = new byte[32];
        ObjectId id1 = ObjectId.random();
        ObjectMetadata a = new ObjectMetadata(id1, "a.txt", "text/plain", 1, 1, 0, 0,
                CompressionAlgorithm.NONE, 1, 200, root);
        ObjectMetadata dupId = new ObjectMetadata(id1, "b.txt", "text/plain", 1, 1, 0, 0,
                CompressionAlgorithm.NONE, 1, 300, root);
        ObjectMetadata dupPath = new ObjectMetadata(ObjectId.random(), "a.txt", "text/plain", 1, 1, 0, 0,
                CompressionAlgorithm.NONE, 1, 300, root);

        assertThrows(InvalidFormatException.class, () -> new ContainerManifest(0, 0, root, List.of(a, dupId)));
        assertThrows(InvalidFormatException.class, () -> new ContainerManifest(0, 0, root, List.of(a, dupPath)));
    }

    @Test
    void rejectsBloatedObjectCountAndTrailingBytes() {
        byte[] valid = ManifestCodec.serialize(new ContainerManifest(1L, 2L, new byte[32], List.of()));

        byte[] bloatedCount = valid.clone();
        ByteBuffer.wrap(bloatedCount).order(ByteOrder.BIG_ENDIAN).putInt(48, ContainerLimits.MAX_OBJECT_COUNT + 1);
        assertThrows(SecurityLimitExceededException.class, () -> ManifestCodec.deserialize(bloatedCount));

        byte[] withTrailing = new byte[valid.length + 1];
        System.arraycopy(valid, 0, withTrailing, 0, valid.length);
        assertThrows(InvalidFormatException.class, () -> ManifestCodec.deserialize(withTrailing));
    }

    @Test
    void manifestEnvelopeStreamRejectsOversizedLengthBeforeAllocation() throws Exception {
        ManifestEnvelope envelope = new ManifestEnvelope(1, 0, new byte[12], new byte[] {1, 2, 3}, new byte[16]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        envelope.writeTo(out);
        byte[] encoded = out.toByteArray();
        assertEquals(envelope, ManifestEnvelope.readFrom(new ByteArrayInputStream(encoded)));

        byte[] oversized = encoded.clone();
        ByteBuffer.wrap(oversized).order(ByteOrder.BIG_ENDIAN).putInt(16, ContainerLimits.MAX_MANIFEST_BYTES + 1);
        assertThrows(SecurityLimitExceededException.class,
                () -> ManifestEnvelope.readFrom(new ByteArrayInputStream(oversized)));

        byte[] truncated = new byte[encoded.length - 2];
        System.arraycopy(encoded, 0, truncated, 0, truncated.length);
        assertThrows(InvalidFormatException.class,
                () -> ManifestEnvelope.readFrom(new ByteArrayInputStream(truncated)));
        assertArrayEquals(new byte[] {1, 2, 3}, envelope.ciphertext());
    }
}
