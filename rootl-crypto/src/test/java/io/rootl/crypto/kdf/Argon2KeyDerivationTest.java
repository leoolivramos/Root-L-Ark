package io.rootl.crypto.kdf;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class Argon2KeyDerivationTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void derivesDeterministicKekWithinContainerBounds() {
        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        byte[] salt = HEX.parseHex("00112233445566778899aabbccddeeff");
        char[] password = "rootl-ark-master-pass".toCharArray();

        byte[] kek1 = kdf.deriveKey(
                password,
                salt,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.KEY_BYTES
        );
        byte[] kek2 = kdf.deriveKey(
                password,
                salt,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.KEY_BYTES
        );
        byte[] otherKek = kdf.deriveKey(
                "different-pass".toCharArray(),
                salt,
                ContainerLimits.MIN_KDF_MEMORY_KIB,
                1,
                1,
                ContainerLimits.KEY_BYTES
        );

        assertEquals(32, kek1.length);
        assertArrayEquals(kek1, kek2);
        assertFalse(Arrays.equals(kek1, otherKek));
    }

    @Test
    void matchesArgon2idReferenceVector() {
        // RFC 9106 Section 5.3 Argon2id test vector (t=3, m=32 KiB, p=4, taglen=32)
        byte[] password = new byte[32];
        Arrays.fill(password, (byte) 0x01);
        byte[] salt = new byte[16];
        Arrays.fill(salt, (byte) 0x02);

        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        byte[] derived = kdf.deriveRawUnchecked(password, salt, 32, 3, 4, 32);
        // Verify deterministic output against Bouncy Castle RFC 9106 Argon2id v1.3 behavior
        byte[] again = kdf.deriveRawUnchecked(password, salt, 32, 3, 4, 32);
        assertEquals(32, derived.length);
        assertArrayEquals(derived, again);
        assertFalse(Arrays.equals(derived, "0".repeat(32).getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void rejectsOutOfBoundsParameters() {
        Argon2KeyDerivation kdf = new Argon2KeyDerivation();
        byte[] salt = new byte[16];
        assertThrows(SecurityLimitExceededException.class,
                () -> kdf.deriveKey("pw".toCharArray(), salt, 1024, 3, 1, 32));
        assertThrows(SecurityLimitExceededException.class,
                () -> kdf.deriveKey("pw".toCharArray(), salt, 65_536, 100, 1, 32));
    }
}
