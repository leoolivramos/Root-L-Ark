package io.rootl.core.model;

import java.util.Objects;
import java.util.UUID;

/** Identificador único de 128 bits atribuído a cada contêiner `.rootl`. */
public record ContainerId(UUID value) {
    public ContainerId {
        Objects.requireNonNull(value, "ContainerId value must not be null");
    }

    public static ContainerId random() {
        return new ContainerId(UUID.randomUUID());
    }

    public static ContainerId fromBytes(byte[] bytes) {
        return new ContainerId(UuidCodec.fromBytes(bytes));
    }

    public byte[] toBytes() {
        return UuidCodec.toBytes(value);
    }
}
