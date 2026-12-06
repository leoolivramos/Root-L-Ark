package io.rootl.core.ports;

import java.util.List;

/** Port for computing and verifying structural Merkle tree roots. */
public interface IntegrityTreePort {
    byte[] computeRoot(List<byte[]> leafHashes);
}
