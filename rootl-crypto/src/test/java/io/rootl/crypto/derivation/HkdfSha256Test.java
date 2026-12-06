package io.rootl.crypto.derivation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.rootl.core.model.ContainerId;
import io.rootl.core.model.ObjectId;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class HkdfSha256Test {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void matchesRfc5869TestCase1() {
        byte[] ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = HEX.parseHex("000102030405060708090a0b0c");
        byte[] info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");
        byte[] expectedOkm = HEX.parseHex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        HkdfSha256 hkdf = new HkdfSha256();
        byte[] okm = hkdf.derive(ikm, salt, info, 42);
        assertArrayEquals(expectedOkm, okm);
    }

    @Test
    void separatesDomainAndObjectSubkeys() {
        byte[] dek = new byte[32];
        Arrays.fill(dek, (byte) 0x42);
        ContainerId cid = ContainerId.random();
        ObjectId oid1 = ObjectId.random();
        ObjectId oid2 = ObjectId.random();

        HkdfSha256 hkdf = new HkdfSha256();
        byte[] manifestKey = hkdf.deriveManifestKey(dek, cid);
        byte[] objectMaster = hkdf.deriveObjectMasterKey(dek, cid);
        byte[] integrityKey = hkdf.deriveIntegrityKey(dek, cid);
        byte[] subkey1 = hkdf.deriveObjectSubkey(objectMaster, cid, oid1);
        byte[] subkey2 = hkdf.deriveObjectSubkey(objectMaster, cid, oid2);

        assertFalse(Arrays.equals(manifestKey, objectMaster));
        assertFalse(Arrays.equals(manifestKey, integrityKey));
        assertFalse(Arrays.equals(objectMaster, integrityKey));
        assertFalse(Arrays.equals(subkey1, subkey2));
        assertArrayEquals(subkey1, hkdf.deriveObjectSubkey(objectMaster, cid, oid1));
    }
}
