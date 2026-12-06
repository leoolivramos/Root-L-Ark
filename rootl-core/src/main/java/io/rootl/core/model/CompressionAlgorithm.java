package io.rootl.core.model;

import io.rootl.core.exceptions.InvalidFormatException;

/** Supported pre-encryption compression algorithms for stored objects. */
public enum CompressionAlgorithm {
    NONE(0x00),
    ZSTD(0x01);

    private final int code;

    CompressionAlgorithm(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    public static CompressionAlgorithm fromCode(int code) {
        for (CompressionAlgorithm alg : values()) {
            if (alg.code == code) {
                return alg;
            }
        }
        throw new InvalidFormatException("Unsupported compression algorithm code: 0x" + Integer.toHexString(code));
    }
}
