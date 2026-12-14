package io.rootl.crypto.derivation;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import io.rootl.core.ports.SubkeyDerivationPort;
import java.util.Objects;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/** Derivação de subchaves HKDF-SHA-256 (RFC 5869) com separação explícita de contexto do RootL Ark. */
public final class HkdfSha256 implements SubkeyDerivationPort {
    @Override
    public byte[] derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int outputBytes) {
        Objects.requireNonNull(inputKeyMaterial, "inputKeyMaterial must not be null");
        if (outputBytes <= 0 || outputBytes > 255 * ContainerLimits.SHA256_BYTES) {
            throw new IllegalArgumentException("Invalid HKDF output length: " + outputBytes);
        }
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(inputKeyMaterial, salt, info));
        byte[] out = new byte[outputBytes];
        hkdf.generateBytes(out, 0, outputBytes);
        return out;
    }

    public byte[] deriveManifestKey(byte[] dek, ContainerId containerId) {
        return deriveDomainKey(dek, containerId.toBytes(), HkdfLabels.MANIFEST_PREFIX, containerId.toBytes());
    }

    public byte[] deriveObjectMasterKey(byte[] dek, ContainerId containerId) {
        return deriveDomainKey(dek, containerId.toBytes(), HkdfLabels.OBJECT_MASTER_PREFIX, containerId.toBytes());
    }

    public byte[] deriveObjectSubkey(byte[] objectMasterKey, ContainerId containerId, ObjectId objectId) {
        return deriveDomainKey(objectMasterKey, containerId.toBytes(), HkdfLabels.OBJECT_SUBKEY_PREFIX, objectId.toBytes());
    }

    public byte[] deriveIntegrityKey(byte[] dek, ContainerId containerId) {
        return deriveDomainKey(dek, containerId.toBytes(), HkdfLabels.INTEGRITY_PREFIX, containerId.toBytes());
    }

    private byte[] deriveDomainKey(byte[] ikm, byte[] salt, byte[] prefix, byte[] idBytes) {
        Objects.requireNonNull(ikm, "ikm must not be null");
        if (ikm.length != ContainerLimits.KEY_BYTES) {
            throw new IllegalArgumentException("Expected 32-byte key material");
        }
        byte[] info = new byte[prefix.length + idBytes.length];
        System.arraycopy(prefix, 0, info, 0, prefix.length);
        System.arraycopy(idBytes, 0, info, prefix.length, idBytes.length);
        return derive(ikm, salt, info, ContainerLimits.KEY_BYTES);
    }
}
