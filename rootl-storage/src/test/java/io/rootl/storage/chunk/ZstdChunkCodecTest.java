package io.rootl.storage.chunk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ZstdChunkCodecTest {
    @Test
    void selectsCompressionBasedOnMediaExtension() {
        assertEquals(CompressionAlgorithm.ZSTD, CompressionPolicy.selectForPath("docs/contrato.txt"));
        assertEquals(CompressionAlgorithm.ZSTD, CompressionPolicy.selectForPath("dados/planilha.csv"));
        assertEquals(CompressionAlgorithm.NONE, CompressionPolicy.selectForPath("fotos/imagem.jpg"));
        assertEquals(CompressionAlgorithm.NONE, CompressionPolicy.selectForPath("videos/filme.MP4"));
        assertEquals(CompressionAlgorithm.NONE, CompressionPolicy.selectForPath("audio/musica.mp3"));
    }

    @Test
    void compressesAndDecompressesWithDefensiveBounds() {
        byte[] repetitive = "RootL Ark streaming compression test payload. ".repeat(200)
                .getBytes(StandardCharsets.UTF_8);

        byte[] compressed = ZstdChunkCodec.compress(repetitive);
        assertTrue(compressed.length < repetitive.length);

        byte[] restored = ZstdChunkCodec.decompress(compressed, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES);
        assertArrayEquals(repetitive, restored);

        assertThrows(SecurityLimitExceededException.class,
                () -> ZstdChunkCodec.decompress(compressed, 128));
    }

    @Test
    void rejectsCorruptedZstdFrame() {
        byte[] garbage = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05};
        assertThrows(InvalidFormatException.class,
                () -> ZstdChunkCodec.decompress(garbage, ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES));
    }
}
