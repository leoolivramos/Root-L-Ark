package io.rootl.storage.chunk;

import io.rootl.format.parser.ChunkFrame;

/** Contrato funcional para cifrar o payload de um único chunk e produzir um {@link ChunkFrame}. */
@FunctionalInterface
public interface ChunkSealer {
    ChunkFrame seal(int chunkIndex, byte[] payload);
}
