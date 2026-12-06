package io.rootl.format.manifest;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.CompressionAlgorithm;
import io.rootl.core.model.ObjectId;
import io.rootl.core.model.ObjectMetadata;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Deterministic Big-Endian binary serializer and defensive parser for decrypted {@link ContainerManifest} payloads.
 */
public final class ManifestCodec {
    private static final int FIXED_HEADER_BYTES = 8 + 8 + ContainerLimits.SHA256_BYTES + 4;
    private static final int MIN_ENTRY_BYTES = 16 + 2 + 1 + 2 + 8 + 8 + 8 + 8 + 1 + 4 + 8 + 32;

    private ManifestCodec() {
    }

    public static byte[] serialize(ContainerManifest manifest) {
        Objects.requireNonNull(manifest, "manifest must not be null");
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(baos);
            out.writeLong(manifest.containerCreatedAtEpochMs());
            out.writeLong(manifest.containerUpdatedAtEpochMs());
            out.write(manifest.globalMerkleRoot());
            out.writeInt(manifest.entries().size());

            for (ObjectMetadata entry : manifest.entries()) {
                byte[] pathBytes = entry.relativePath().getBytes(StandardCharsets.UTF_8);
                byte[] mimeBytes = entry.mimeType().getBytes(StandardCharsets.UTF_8);
                out.write(entry.objectId().toBytes());
                out.writeShort(pathBytes.length);
                out.write(pathBytes);
                out.writeShort(mimeBytes.length);
                out.write(mimeBytes);
                out.writeLong(entry.originalSize());
                out.writeLong(entry.storedSize());
                out.writeLong(entry.createdAtEpochMs());
                out.writeLong(entry.modifiedAtEpochMs());
                out.writeByte(entry.compression().code());
                out.writeInt(entry.chunkCount());
                out.writeLong(entry.objectOffset());
                out.write(entry.objectMerkleRoot());
            }
            out.flush();
            return baos.toByteArray();
        } catch (IOException ex) {
            throw new IllegalStateException("Unexpected error serializing manifest", ex);
        }
    }

    public static ContainerManifest deserialize(byte[] payload) {
        Objects.requireNonNull(payload, "payload must not be null");
        if (payload.length > ContainerLimits.MAX_MANIFEST_BYTES) {
            throw new SecurityLimitExceededException("Manifest payload exceeds max size: " + payload.length);
        }
        if (payload.length < FIXED_HEADER_BYTES) {
            throw new InvalidFormatException("Truncated manifest header");
        }

        ByteBuffer buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        long createdAt = buf.getLong();
        long updatedAt = buf.getLong();
        byte[] globalRoot = new byte[ContainerLimits.SHA256_BYTES];
        buf.get(globalRoot);

        long unsignedCount = Integer.toUnsignedLong(buf.getInt());
        if (unsignedCount > ContainerLimits.MAX_OBJECT_COUNT) {
            throw new SecurityLimitExceededException("Manifest objectCount exceeds limit: " + unsignedCount);
        }
        int objectCount = (int) unsignedCount;
        if ((long) objectCount * MIN_ENTRY_BYTES > buf.remaining()) {
            throw new InvalidFormatException("Manifest payload too small for declared objectCount: " + objectCount);
        }

        List<ObjectMetadata> entries = new ArrayList<>(objectCount);
        for (int i = 0; i < objectCount; i++) {
            entries.add(readEntry(buf));
        }

        if (buf.hasRemaining()) {
            throw new InvalidFormatException("Unexpected trailing bytes in manifest: " + buf.remaining());
        }
        return new ContainerManifest(createdAt, updatedAt, globalRoot, entries);
    }

    private static ObjectMetadata readEntry(ByteBuffer buf) {
        if (buf.remaining() < MIN_ENTRY_BYTES) {
            throw new InvalidFormatException("Truncated ObjectEntry in manifest");
        }
        byte[] idBytes = new byte[16];
        buf.get(idBytes);
        ObjectId objectId = ObjectId.fromBytes(idBytes);

        int pathLen = Short.toUnsignedInt(buf.getShort());
        if (pathLen < 1 || pathLen > ContainerLimits.MAX_RELATIVE_PATH_BYTES) {
            throw new SecurityLimitExceededException("Invalid relativePathLength: " + pathLen);
        }
        if (buf.remaining() < pathLen + 2) {
            throw new InvalidFormatException("Truncated relativePath in manifest");
        }
        byte[] pathBytes = new byte[pathLen];
        buf.get(pathBytes);
        String relativePath = new String(pathBytes, StandardCharsets.UTF_8);

        int mimeLen = Short.toUnsignedInt(buf.getShort());
        if (mimeLen > ContainerLimits.MAX_MIME_TYPE_BYTES) {
            throw new SecurityLimitExceededException("Invalid mimeTypeLength: " + mimeLen);
        }
        int fixedTail = mimeLen + 8 + 8 + 8 + 8 + 1 + 4 + 8 + ContainerLimits.SHA256_BYTES;
        if (buf.remaining() < fixedTail) {
            throw new InvalidFormatException("Truncated ObjectEntry metadata fields");
        }
        byte[] mimeBytes = new byte[mimeLen];
        buf.get(mimeBytes);
        String mimeType = new String(mimeBytes, StandardCharsets.UTF_8);

        long originalSize = buf.getLong();
        long storedSize = buf.getLong();
        long createdAt = buf.getLong();
        long modifiedAt = buf.getLong();
        CompressionAlgorithm compression = CompressionAlgorithm.fromCode(Byte.toUnsignedInt(buf.get()));
        long unsignedChunkCount = Integer.toUnsignedLong(buf.getInt());
        if (unsignedChunkCount > Integer.MAX_VALUE) {
            throw new SecurityLimitExceededException("chunkCount exceeds signed 32-bit range");
        }
        long objectOffset = buf.getLong();
        if (originalSize < 0 || storedSize < 0 || objectOffset < 0) {
            throw new InvalidFormatException("Negative size or offset in manifest entry");
        }
        byte[] objectMerkleRoot = new byte[ContainerLimits.SHA256_BYTES];
        buf.get(objectMerkleRoot);

        return new ObjectMetadata(
                objectId,
                relativePath,
                mimeType,
                originalSize,
                storedSize,
                createdAt,
                modifiedAt,
                compression,
                (int) unsignedChunkCount,
                objectOffset,
                objectMerkleRoot
        );
    }
}
