package io.rootl.storage.chunk;

/** Port-style functional contract to authenticate and decrypt a single chunk payload. */
@FunctionalInterface
public interface ChunkOpener {
    byte[] open(int chunkIndex, byte[] nonce, byte[] ciphertextWithTag, int plaintextLength);
}
