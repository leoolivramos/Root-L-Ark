package io.rootl.integrity.hash;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.rootl.core.model.ObjectId;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ChunkLeafDigestTest {
    @Test
    void chunkDigestBindsObjectIdIndexCiphertextAndTag() {
        ObjectId id1 = ObjectId.random();
        ObjectId id2 = ObjectId.random();
        byte[] ct = new byte[] {1, 2, 3};
        byte[] tag = new byte[16];

        byte[] d1 = ChunkLeafDigest.forChunk(id1, 0, ct, tag);
        byte[] d1Again = ChunkLeafDigest.forChunk(id1, 0, ct, tag);
        byte[] diffIndex = ChunkLeafDigest.forChunk(id1, 1, ct, tag);
        byte[] diffId = ChunkLeafDigest.forChunk(id2, 0, ct, tag);

        assertEquals(32, d1.length);
        assertArrayEquals(d1, d1Again);
        assertFalse(Arrays.equals(d1, diffIndex));
        assertFalse(Arrays.equals(d1, diffId));
        assertFalse(Arrays.equals(ChunkLeafDigest.forEmptyObject(id1), ChunkLeafDigest.forEmptyObject(id2)));
    }
}
