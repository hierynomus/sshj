/*
 * Copyright (C)2009 - SSHJ Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package net.schmizz.sshj.common;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A server's host key is decoded during key exchange, before it is verified, so a length inside the key blob must
 * be checked before it sizes an allocation.
 */
public class PublicKeyLengthTest {

    /** The largest length a uint32 read as an int can give; HotSpot refuses such an array outright. */
    private static final long HUGE = 0x7fffffffL;

    /** Read as an int this is -1. */
    private static final long NEGATIVE = 0xffffffffL;

    @ParameterizedTest
    @ValueSource(strings = {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"})
    public void rejectsHugeEd25519KeyLength(String keyType) {
        assertRejected(new Buffer.PlainBuffer().putString(keyType).putUInt32(HUGE));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"})
    public void rejectsNegativeEd25519KeyLength(String keyType) {
        assertRejected(new Buffer.PlainBuffer().putString(keyType).putUInt32(NEGATIVE));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"})
    public void rejectsEd25519KeyLongerThanTheBlob(String keyType) {
        assertRejected(new Buffer.PlainBuffer().putString(keyType).putUInt32(32).putRawBytes(new byte[8]));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com"})
    public void rejectsNegativeEcdsaPointLength(String keyType) {
        assertRejected(new Buffer.PlainBuffer().putString(keyType).putString("nistp256").putUInt32(NEGATIVE)
                .putByte((byte) 0x04));
    }

    @Test
    public void rejectsEcdsaPointLongerThanTheBlob() {
        assertRejected(new Buffer.PlainBuffer().putString("ecdsa-sha2-nistp256").putString("nistp256").putUInt32(65)
                .putByte((byte) 0x04).putRawBytes(new byte[10]));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 64})
    public void rejectsMalformedEcdsaPoint(int length) {
        final byte[] point = new byte[length];
        if (length > 0) {
            point[0] = 0x04;
        }
        assertRejected(new Buffer.PlainBuffer().putString("ecdsa-sha2-nistp256").putString("nistp256").putBytes(point));
    }

    @Test
    public void rejectsCompressedEcdsaPoint() {
        final byte[] point = new byte[65];
        point[0] = 0x02;
        assertRejected(new Buffer.PlainBuffer().putString("ecdsa-sha2-nistp256").putString("nistp256").putBytes(point));
    }

    @ParameterizedTest
    @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
    public void ecdsaKeysStillRoundTrip(String curve) throws Exception {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        final PublicKey key = generator.generateKeyPair().getPublic();

        final PublicKey decoded = new Buffer.PlainBuffer().putPublicKey(key).readPublicKey();

        // The decoded key may come from another provider, so compare the point rather than the objects.
        assertEquals(((ECPublicKey) key).getW(), ((ECPublicKey) decoded).getW());
    }

    /**
     * The blob must be refused as malformed: not by running out of memory, and not with an unchecked exception from
     * a negative or too large array.
     */
    private static void assertRejected(Buffer.PlainBuffer blob) {
        final Throwable thrown = assertThrows(Throwable.class, blob::readPublicKey);
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            assertTrue(!(t instanceof Error)
                            && !(t instanceof NegativeArraySizeException)
                            && !(t instanceof IndexOutOfBoundsException),
                    () -> "rejected the wrong way: " + thrown);
        }
        assertTrue(thrown instanceof Buffer.BufferException || thrown instanceof SSHRuntimeException,
                () -> "unexpected exception: " + thrown);
    }
}
