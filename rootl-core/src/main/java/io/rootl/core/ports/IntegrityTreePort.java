package io.rootl.core.ports;

import java.util.List;

/** Porta para cálculo e validação de raízes estruturais em árvore de Merkle. */
public interface IntegrityTreePort {
    byte[] computeRoot(List<byte[]> leafHashes);
}
