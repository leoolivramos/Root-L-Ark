package io.rootl.format.header;

/** Constantes binárias oficiais do formato ROOTL v1.0. */
public final class FormatConstants {
    public static final byte[] MAGIC = new byte[] {'R', 'O', 'O', 'T', 'L', 0x00, 0x01, 0x0A};
    public static final int FORMAT_MAJOR = 1;
    public static final int FORMAT_MINOR = 0;

    public static final int HEADER_BYTES = 64;
    public static final int KEY_ENVELOPE_BYTES = 64;
    public static final int FOOTER_BYTES = 40;

    public static final int KDF_ARGON2ID = 0x01;
    public static final int CIPHER_AES_256_GCM = 0x01;
    public static final int WRAP_AES_256_GCM = 0x01;

    private FormatConstants() {
    }
}
