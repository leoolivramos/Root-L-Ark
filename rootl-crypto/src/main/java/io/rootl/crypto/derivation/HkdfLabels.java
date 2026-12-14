package io.rootl.crypto.derivation;

import java.nio.charset.StandardCharsets;

/** Rótulos canônicos de separação de domínio do HKDF-SHA-256 no RootL Ark v1. */
public final class HkdfLabels {
    public static final byte[] MANIFEST_PREFIX = "rootl-ark:v1:manifest".getBytes(StandardCharsets.UTF_8);
    public static final byte[] OBJECT_MASTER_PREFIX = "rootl-ark:v1:object-master".getBytes(StandardCharsets.UTF_8);
    public static final byte[] OBJECT_SUBKEY_PREFIX = "rootl-ark:v1:object:".getBytes(StandardCharsets.UTF_8);
    public static final byte[] INTEGRITY_PREFIX = "rootl-ark:v1:integrity".getBytes(StandardCharsets.UTF_8);

    private HkdfLabels() {
    }
}
