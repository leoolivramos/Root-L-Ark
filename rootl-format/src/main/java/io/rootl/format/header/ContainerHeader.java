package io.rootl.format.header;

import io.rootl.core.domain.ContainerLimits;
import io.rootl.core.exceptions.InvalidFormatException;
import io.rootl.core.exceptions.SecurityLimitExceededException;
import io.rootl.core.model.ContainerId;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Cabeçalho externo determinístico de 64 bytes para contêineres `.rootl` v1.
 * <p>Mantido desacoplado de bibliotecas criptográficas e de E/S em sistema de arquivos.</p>
 */
public record ContainerHeader(
        int formatMajor,
        int formatMinor,
        int flags,
        int kdfAlgorithm,
        int cipherAlgorithm,
        int kdfMemoryKiB,
        int kdfIterations,
        int kdfParallelism,
        int chunkSizeBytes,
        byte[] salt,
        ContainerId containerId
) {
    public ContainerHeader {
        Objects.requireNonNull(salt, "salt must not be null");
        Objects.requireNonNull(containerId, "containerId must not be null");

        if (formatMajor != FormatConstants.FORMAT_MAJOR) {
            throw new InvalidFormatException("Unsupported format major version: " + formatMajor);
        }
        if (formatMinor < 0 || formatMinor > 0xFFFF) {
            throw new InvalidFormatException("Invalid format minor version: " + formatMinor);
        }
        if (flags != 0) {
            throw new InvalidFormatException("Unsupported header flags: 0x" + Integer.toHexString(flags));
        }
        if (kdfAlgorithm != FormatConstants.KDF_ARGON2ID) {
            throw new InvalidFormatException("Unsupported KDF algorithm id: " + kdfAlgorithm);
        }
        if (cipherAlgorithm != FormatConstants.CIPHER_AES_256_GCM) {
            throw new InvalidFormatException("Unsupported cipher algorithm id: " + cipherAlgorithm);
        }
        if (kdfMemoryKiB < ContainerLimits.MIN_KDF_MEMORY_KIB || kdfMemoryKiB > ContainerLimits.MAX_KDF_MEMORY_KIB) {
            throw new SecurityLimitExceededException("KDF memoryKiB outside allowed range: " + kdfMemoryKiB);
        }
        if (kdfIterations < ContainerLimits.MIN_KDF_ITERATIONS || kdfIterations > ContainerLimits.MAX_KDF_ITERATIONS) {
            throw new SecurityLimitExceededException("KDF iterations outside allowed range: " + kdfIterations);
        }
        if (kdfParallelism < ContainerLimits.MIN_KDF_PARALLELISM || kdfParallelism > ContainerLimits.MAX_KDF_PARALLELISM) {
            throw new SecurityLimitExceededException("KDF parallelism outside allowed range: " + kdfParallelism);
        }
        if (chunkSizeBytes < ContainerLimits.MIN_CHUNK_SIZE_BYTES || chunkSizeBytes > ContainerLimits.MAX_CHUNK_SIZE_BYTES) {
            throw new SecurityLimitExceededException("Chunk size outside allowed range: " + chunkSizeBytes);
        }
        if (salt.length != ContainerLimits.SALT_BYTES) {
            throw new InvalidFormatException("Salt must be exactly " + ContainerLimits.SALT_BYTES + " bytes");
        }
        salt = salt.clone();
    }

    @Override
    public byte[] salt() {
        return salt.clone();
    }

    public byte[] toBytes() {
        ByteBuffer buf = ByteBuffer.allocate(FormatConstants.HEADER_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(FormatConstants.MAGIC);
        buf.putShort((short) formatMajor);
        buf.putShort((short) formatMinor);
        buf.putShort((short) flags);
        buf.put((byte) kdfAlgorithm);
        buf.put((byte) cipherAlgorithm);
        buf.putInt(kdfMemoryKiB);
        buf.putInt(kdfIterations);
        buf.putInt(kdfParallelism);
        buf.putInt(chunkSizeBytes);
        buf.put(salt);
        buf.put(containerId.toBytes());
        return buf.array();
    }

    public static ContainerHeader fromBytes(byte[] raw) {
        Objects.requireNonNull(raw, "raw header bytes must not be null");
        if (raw.length != FormatConstants.HEADER_BYTES) {
            throw new InvalidFormatException("Header must be " + FormatConstants.HEADER_BYTES + " bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[FormatConstants.MAGIC.length];
        buf.get(magic);
        if (!Arrays.equals(magic, FormatConstants.MAGIC)) {
            throw new InvalidFormatException("Invalid .rootl magic header");
        }

        int major = Short.toUnsignedInt(buf.getShort());
        int minor = Short.toUnsignedInt(buf.getShort());
        int flags = Short.toUnsignedInt(buf.getShort());
        int kdfAlg = Byte.toUnsignedInt(buf.get());
        int cipherAlg = Byte.toUnsignedInt(buf.get());
        int memKiB = buf.getInt();
        int iterations = buf.getInt();
        int parallelism = buf.getInt();
        int chunkSize = buf.getInt();

        byte[] salt = new byte[ContainerLimits.SALT_BYTES];
        buf.get(salt);
        byte[] idBytes = new byte[16];
        buf.get(idBytes);

        return new ContainerHeader(
                major,
                minor,
                flags,
                kdfAlg,
                cipherAlg,
                memKiB,
                iterations,
                parallelism,
                chunkSize,
                salt,
                ContainerId.fromBytes(idBytes)
        );
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ContainerHeader that)) return false;
        return formatMajor == that.formatMajor
                && formatMinor == that.formatMinor
                && flags == that.flags
                && kdfAlgorithm == that.kdfAlgorithm
                && cipherAlgorithm == that.cipherAlgorithm
                && kdfMemoryKiB == that.kdfMemoryKiB
                && kdfIterations == that.kdfIterations
                && kdfParallelism == that.kdfParallelism
                && chunkSizeBytes == that.chunkSizeBytes
                && Arrays.equals(salt, that.salt)
                && containerId.equals(that.containerId);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(formatMajor, formatMinor, flags, kdfAlgorithm, cipherAlgorithm,
                kdfMemoryKiB, kdfIterations, kdfParallelism, chunkSizeBytes, containerId);
        return 31 * result + Arrays.hashCode(salt);
    }
}
