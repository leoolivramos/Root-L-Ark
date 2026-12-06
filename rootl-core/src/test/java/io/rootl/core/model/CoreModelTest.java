package io.rootl.core.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.rootl.core.exceptions.InvalidFormatException;
import org.junit.jupiter.api.Test;

class CoreModelTest {
    @Test
    void containerAndObjectIdsRoundTripBytes() {
        ContainerId cid = ContainerId.random();
        ObjectId oid = ObjectId.random();
        assertEquals(cid, ContainerId.fromBytes(cid.toBytes()));
        assertEquals(oid, ObjectId.fromBytes(oid.toBytes()));
    }

    @Test
    void compressionAlgorithmRejectsUnknownCode() {
        assertEquals(CompressionAlgorithm.NONE, CompressionAlgorithm.fromCode(0x00));
        assertEquals(CompressionAlgorithm.ZSTD, CompressionAlgorithm.fromCode(0x01));
        assertThrows(InvalidFormatException.class, () -> CompressionAlgorithm.fromCode(0x7F));
    }
}
