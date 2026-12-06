package io.rootl.crypto.keymanagement;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.AuthenticationFailedException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.WrappedKey;
import io.rootl.crypto.derivation.HkdfSha256;
import io.rootl.crypto.encryption.AesGcmCipher;
import io.rootl.crypto.encryption.ChunkAad;
import io.rootl.crypto.encryption.ChunkNonce;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class KeyWrapAndChunkCryptoTest {
    @Test
    void wrapAndUnwrapBindHeaderAad() {
        CryptoRandom rng = new CryptoRandom();
        byte[] kek = rng.randomDek();
        byte[] dek = rng.randomDek();
        byte[] nonce = rng.randomNonce();
        byte[] header = rng.nextBytes(64);

        KeyWrapService service = new KeyWrapService(new AesGcmCipher());
        WrappedKey wrapped = service.wrapDek(kek, dek, nonce, header);
        assertArrayEquals(dek, service.unwrapDek(kek, wrapped, header));

        byte[] wrongKek = rng.randomDek();
        assertThrows(AuthenticationFailedException.class, () -> service.unwrapDek(wrongKek, wrapped, header));

        byte[] tamperedHeader = header.clone();
        tamperedHeader[10] ^= 0x01;
        assertThrows(AuthenticationFailedException.class, () -> service.unwrapDek(kek, wrapped, tamperedHeader));
    }

    @Test
    void chunkNonceAndAadProtectOrderAndLength() {
        CryptoRandom rng = new CryptoRandom();
        byte[] dek = rng.randomDek();
        ContainerId cid = ContainerId.random();
        ObjectId oid = ObjectId.random();

        try (KeyContext ctx = KeyContext.forContainer(dek, cid, new HkdfSha256())) {
            byte[] objectKey = ctx.deriveObjectSubkey(oid);
            byte[] prefix = rng.randomNoncePrefix();
            byte[] n0 = ChunkNonce.forChunk(prefix, 0);
            byte[] n1 = ChunkNonce.forChunk(prefix, 1);
            assertFalse(Arrays.equals(n0, n1));

            byte[] payload = "chunk-0-data".getBytes(StandardCharsets.UTF_8);
            byte[] aad0 = ChunkAad.build(1, 0, cid, oid, 0, payload.length, CompressionAlgorithm.NONE);
            byte[] aad1 = ChunkAad.build(1, 0, cid, oid, 1, payload.length, CompressionAlgorithm.NONE);

            AesGcmCipher cipher = new AesGcmCipher();
            byte[] sealed = cipher.encrypt(objectKey, n0, payload, aad0);
            assertArrayEquals(payload, cipher.decrypt(objectKey, n0, sealed, aad0));
            assertThrows(AuthenticationFailedException.class, () -> cipher.decrypt(objectKey, n0, sealed, aad1));
        }
    }
}
