package io.rootl.storage.chunk;

import io.rootl.format.parser.ChunkFrame;

/** Callback notified as each {@link ChunkFrame} is streamed, enabling incremental Merkle hashing. */
@FunctionalInterface
public interface ChunkLeafObserver {
    void onChunk(ChunkFrame frame);
}
