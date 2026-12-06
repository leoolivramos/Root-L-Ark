package io.rootl.format.serializer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.model.ContainerId;
import io.rootl.format.header.ContainerHeader;
import io.rootl.format.header.FormatConstants;
import io.rootl.format.header.KeyEnvelope;
import io.rootl.format.manifest.ManifestEnvelope;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import org.junit.jupiter.api.Test;

class ContainerStreamCodecTest {
    @Test
    void writesAndReadsEmptyContainerStream() throws Exception {
        ContainerHeader header = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                new byte[16],
                ContainerId.random()
        );
        KeyEnvelope envelope = new KeyEnvelope(1, new byte[12], new byte[32], new byte[16]);
        ManifestEnvelope manifest = new ManifestEnvelope(1, 0, new byte[12], new byte[52], new byte[16]);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ContainerStreamCodec.writeContainer(
                out, header, envelope, manifest, InputStream.nullInputStream(), 0L, 0);

        byte[] raw = out.toByteArray();
        int expectedLength = FormatConstants.HEADER_BYTES
                + FormatConstants.KEY_ENVELOPE_BYTES
                + manifest.totalEncodedBytes()
                + FormatConstants.FOOTER_BYTES;
        assertEquals(expectedLength, raw.length);

        ContainerStreamCodec.EmptyContainer parsed =
                ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(raw));
        assertEquals(header, parsed.header());
        assertEquals(envelope, parsed.keyEnvelope());
        assertEquals(manifest, parsed.manifestEnvelope());
        assertEquals(0, parsed.footer().objectCount());

        // Trailing garbage after footer must be rejected
        byte[] withTrailing = new byte[raw.length + 1];
        System.arraycopy(raw, 0, withTrailing, 0, raw.length);
        assertThrows(InvalidFormatException.class,
                () -> ContainerStreamCodec.readEmptyContainer(new ByteArrayInputStream(withTrailing)));
    }
}
