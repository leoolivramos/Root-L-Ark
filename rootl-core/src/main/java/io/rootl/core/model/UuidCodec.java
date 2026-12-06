package io.rootl.core.model;

import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.UUID;

final class UuidCodec {
    private UuidCodec() {
    }

    static byte[] toBytes(UUID uuid) {
        Objects.requireNonNull(uuid, "uuid must not be null");
        ByteBuffer buffer = ByteBuffer.allocate(16);
        buffer.putLong(uuid.getMostSignificantBits());
        buffer.putLong(uuid.getLeastSignificantBits());
        return buffer.array();
    }

    static UUID fromBytes(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes must not be null");
        if (bytes.length != 16) {
            throw new IllegalArgumentException("UUID requires exactly 16 bytes, got " + bytes.length);
        }
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        return new UUID(buffer.getLong(), buffer.getLong());
    }
}
