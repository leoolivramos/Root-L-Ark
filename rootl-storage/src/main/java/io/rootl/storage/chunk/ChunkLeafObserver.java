package io.rootl.storage.chunk;

import io.rootl.format.parser.ChunkFrame;

/** Callback notificado conforme cada {@link ChunkFrame} é processado, permitindo cálculo incremental da árvore de Merkle. */
@FunctionalInterface
public interface ChunkLeafObserver {
    void onChunk(ChunkFrame frame);
}
