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
package net.schmizz.sshj.transport.kex;

import net.schmizz.sshj.transport.random.JCERandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ECDHTest {

    @ParameterizedTest
    @CsvSource({"secp256r1, 32", "secp384r1, 48"})
    void computesFixedWidthSecretAndPreservesClassicalResult(String curve, int fieldBytes)
            throws GeneralSecurityException {
        assertTrue(ECDH.isSupported(curve));
        ECDH client = initialize(curve);
        ECDH peer = initialize(curve);
        assertEquals(2 * fieldBytes + 1, client.getE().length);

        byte[] sharedSecret = client.computeSharedSecret(peer.getE());
        assertEquals(fieldBytes, sharedSecret.length);
        assertArrayEquals(sharedSecret, peer.computeSharedSecret(client.getE()));
        assertNull(client.getK());

        peer.computeK(client.getE());
        assertEquals(new BigInteger(1, sharedSecret), peer.getK());
    }

    @Test
    void rejectsUnsupportedNamedCurve() {
        assertFalse(ECDH.isSupported("unknown-curve"));
    }

    @Test
    void rejectsInvalidPointEncodingsAndCoordinates() throws GeneralSecurityException {
        ECDH ecdh = initialize("secp256r1");
        assertThrows(InvalidKeyException.class, () -> ecdh.computeSharedSecret(new byte[0]));

        byte[] pointAtOrigin = new byte[65];
        pointAtOrigin[0] = 0x04;
        assertThrows(InvalidKeyException.class, () -> ecdh.computeSharedSecret(pointAtOrigin));

        byte[] compressedPointOutsideField = new byte[33];
        compressedPointOutsideField[0] = 0x02;
        Arrays.fill(compressedPointOutsideField, 1, compressedPointOutsideField.length, (byte) 0xff);
        assertThrows(InvalidKeyException.class, () -> ecdh.computeSharedSecret(compressedPointOutsideField));
    }

    private static ECDH initialize(String curve) throws GeneralSecurityException {
        ECDH ecdh = new ECDH();
        ecdh.init(new ECGenParameterSpec(curve), new JCERandom.Factory());
        return ecdh;
    }
}
