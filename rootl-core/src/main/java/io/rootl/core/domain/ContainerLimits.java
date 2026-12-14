package io.rootl.core.domain;

/** Limites defensivos e valores padrão definidos pela especificação ROOTL Format v1. */
public final class ContainerLimits {
    public static final int DEFAULT_CHUNK_SIZE_BYTES = 4 * 1024 * 1024;
    public static final int MIN_CHUNK_SIZE_BYTES = 64 * 1024;
    public static final int MAX_CHUNK_SIZE_BYTES = 16 * 1024 * 1024;

    public static final int SALT_BYTES = 16;
    public static final int KEY_BYTES = 32;
    public static final int GCM_NONCE_BYTES = 12;
    public static final int GCM_TAG_BYTES = 16;
    public static final int SHA256_BYTES = 32;

    public static final int DEFAULT_KDF_MEMORY_KIB = 65_536;
    public static final int MIN_KDF_MEMORY_KIB = 8_192;
    public static final int MAX_KDF_MEMORY_KIB = 1_048_576;

    public static final int DEFAULT_KDF_ITERATIONS = 3;
    public static final int MIN_KDF_ITERATIONS = 1;
    public static final int MAX_KDF_ITERATIONS = 64;

    public static final int DEFAULT_KDF_PARALLELISM = 1;
    public static final int MIN_KDF_PARALLELISM = 1;
    public static final int MAX_KDF_PARALLELISM = 16;

    public static final int MAX_MANIFEST_BYTES = 64 * 1024 * 1024;
    public static final int MAX_OBJECT_COUNT = 1_000_000;
    public static final int MAX_RELATIVE_PATH_BYTES = 4_096;
    public static final int MAX_MIME_TYPE_BYTES = 256;

    private ContainerLimits() {
    }
}
