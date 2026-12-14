package io.rootl.storage.chunk;

/** Contrato funcional para autenticar e decifrar o payload de um único chunk. */
@FunctionalInterface
public interface ChunkOpener {
    byte[] open(int chunkIndex, byte[] nonce, byte[] ciphertextWithTag, int plaintextLength);
}
