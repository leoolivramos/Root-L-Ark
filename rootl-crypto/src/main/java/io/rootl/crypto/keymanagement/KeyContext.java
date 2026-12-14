package io.rootl.crypto.keymanagement;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.crypto.derivation.HkdfSha256;
import java.util.Arrays;
import java.util.Objects;

/**
 * Mantém em memória a DEK ativa e suas subchaves HKDF vinculadas ao contêiner,
 * zerando todo o material sensível ao executar {@link #close()}.
 */
public final class KeyContext implements AutoCloseable {
    private final byte[] dek;
    private final ContainerId containerId;
    private final byte[] manifestKey;
    private final byte[] objectMasterKey;
    private final byte[] integrityKey;
    private final HkdfSha256 hkdf;
    private boolean closed;

    public KeyContext(byte[] dek) {
        Objects.requireNonNull(dek, "dek must not be null");
        if (dek.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("DEK must be " + ContainerLimits.KEY_BYTES + " bytes");
        }
        this.dek = dek.clone();
        this.containerId = null;
        this.manifestKey = null;
        this.objectMasterKey = null;
        this.integrityKey = null;
        this.hkdf = null;
    }

    private KeyContext(byte[] dek, ContainerId containerId, HkdfSha256 hkdf) {
        this.dek = dek.clone();
        this.containerId = Objects.requireNonNull(containerId, "containerId must not be null");
        this.hkdf = Objects.requireNonNull(hkdf, "hkdf must not be null");
        this.manifestKey = hkdf.deriveManifestKey(this.dek, containerId);
        this.objectMasterKey = hkdf.deriveObjectMasterKey(this.dek, containerId);
        this.integrityKey = hkdf.deriveIntegrityKey(this.dek, containerId);
    }

    public static KeyContext forContainer(byte[] dek, ContainerId containerId, HkdfSha256 hkdf) {
        Objects.requireNonNull(dek, "dek must not be null");
        if (dek.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("DEK must be " + ContainerLimits.KEY_BYTES + " bytes");
        }
        return new KeyContext(dek, containerId, hkdf);
    }

    public byte[] dekCopy() {
        ensureOpen();
        return dek.clone();
    }

    public byte[] manifestKeyCopy() {
        ensureScoped();
        return manifestKey.clone();
    }

    public byte[] integrityKeyCopy() {
        ensureScoped();
        return integrityKey.clone();
    }

    public byte[] deriveObjectSubkey(ObjectId objectId) {
        ensureScoped();
        Objects.requireNonNull(objectId, "objectId must not be null");
        return hkdf.deriveObjectSubkey(objectMasterKey, containerId, objectId);
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("KeyContext has been closed");
        }
    }

    private void ensureScoped() {
        ensureOpen();
        if (containerId == null) {
            throw new IllegalStateException("KeyContext is not bound to a ContainerId");
        }
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(dek, (byte) 0);
            if (manifestKey != null) Arrays.fill(manifestKey, (byte) 0);
            if (objectMasterKey != null) Arrays.fill(objectMasterKey, (byte) 0);
            if (integrityKey != null) Arrays.fill(integrityKey, (byte) 0);
            closed = true;
        }
    }
}
