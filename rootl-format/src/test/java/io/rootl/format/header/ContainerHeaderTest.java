package io.rootl.format.header;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.ContainerId;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class ContainerHeaderTest {
    @Test
    void serializesAndParsesHeaderDeterministically() {
        byte[] salt = new byte[ContainerLimits.SALT_BYTES];
        for (int i = 0; i < salt.length; i++) {
            salt[i] = (byte) (i + 1);
        }
        ContainerHeader original = new ContainerHeader(
                FormatConstants.FORMAT_MAJOR,
                FormatConstants.FORMAT_MINOR,
                0,
                FormatConstants.KDF_ARGON2ID,
                FormatConstants.CIPHER_AES_256_GCM,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                salt,
                ContainerId.random()
        );

        byte[] encoded = original.toBytes();
        assertEquals(FormatConstants.HEADER_BYTES, encoded.length);
        assertEquals(original, ContainerHeader.fromBytes(encoded));
    }

    @Test
    void rejectsTamperedMagicAndExcessiveKdfMemory() {
        ContainerHeader header = new ContainerHeader(
                1, 0, 0, 1, 1,
                ContainerLimits.DEFAULT_KDF_MEMORY_KIB,
                ContainerLimits.DEFAULT_KDF_ITERATIONS,
                ContainerLimits.DEFAULT_KDF_PARALLELISM,
                ContainerLimits.DEFAULT_CHUNK_SIZE_BYTES,
                new byte[16],
                ContainerId.random()
        );
        byte[] raw = header.toBytes();

        // Excessive Argon2 memory declared in header must fail before KDF allocation
        byte[] bloatedKdf = raw.clone();
        ByteBuffer.wrap(bloatedKdf).order(ByteOrder.BIG_ENDIAN).putInt(0x10, 8_000_000);
        assertThrows(SecurityLimitExceededException.class, () -> ContainerHeader.fromBytes(bloatedKdf));

        // Corrupt magic
        byte[] badMagic = raw.clone();
        badMagic[0] = 'X';
        assertThrows(InvalidFormatException.class, () -> ContainerHeader.fromBytes(badMagic));
    }
}
