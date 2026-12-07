package io.rootl.storage.chunk;

import io.rootl.format.parser.ChunkFrame;

/** Port-style functional contract to encrypt a single chunk payload into a {@link ChunkFrame}. */
@FunctionalInterface
public interface ChunkSealer {
    ChunkFrame seal(int chunkIndex, byte[] payload);
}
