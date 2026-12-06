package io.rootl.core.model;

import java.util.Objects;
import java.util.UUID;

/** Unique 128-bit identifier for a stored object, independent of file name or path. */
public record ObjectId(UUID value) {
    public ObjectId {
        Objects.requireNonNull(value, "ObjectId value must not be null");
    }

    public static ObjectId random() {
        return new ObjectId(UUID.randomUUID());
    }

    public static ObjectId fromBytes(byte[] bytes) {
        return new ObjectId(UuidCodec.fromBytes(bytes));
    }

    public byte[] toBytes() {
        return UuidCodec.toBytes(value);
    }
}
