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

import com.hierynomus.sshj.test.SNTRUP;
import net.schmizz.sshj.common.SshjKEM;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.condition.EnabledIf;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class SNTRUP761Test {

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void encapsulateAndDecapsulateProduceMatchingSecret() throws GeneralSecurityException {
        final SNTRUP761 sntrup = new SNTRUP761();

        final byte[] publicKey = sntrup.generateKeyPair();
        assertEquals(SNTRUP761.PUBLIC_KEY_LENGTH, publicKey.length);
        final SshjKEM.Encapsulated server = SNTRUP761.encapsulate(publicKey);

        assertEquals(SNTRUP761.CIPHERTEXT_LENGTH, server.getCiphertext().length);
        assertEquals(SNTRUP761.SHARED_SECRET_LENGTH, server.getSharedSecret().length);
        assertArrayEquals(server.getSharedSecret(), sntrup.decapsulate(server.getCiphertext()));
    }

    /**
     * sntrup761 rejects implicitly: a modified ciphertext decapsulates without error, to a different secret. The
     * key exchange then fails on the host key signature, which covers an exchange hash with the wrong K.
     */
    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void modifiedCiphertextDecapsulatesToOtherSecret() throws GeneralSecurityException {
        final SNTRUP761 sntrup = new SNTRUP761();
        final SshjKEM.Encapsulated server = SNTRUP761.encapsulate(sntrup.generateKeyPair());
        final byte[] ciphertext = server.getCiphertext();
        ciphertext[0] ^= 1;

        final byte[] secret = sntrup.decapsulate(ciphertext);

        assertEquals(SNTRUP761.SHARED_SECRET_LENGTH, secret.length);
        assertFalse(Arrays.equals(server.getSharedSecret(), secret));
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void decapsulateRejectsCiphertextOfWrongLength() throws GeneralSecurityException {
        final SNTRUP761 sntrup = new SNTRUP761();
        sntrup.generateKeyPair();

        assertThrows(GeneralSecurityException.class, () -> sntrup.decapsulate(new byte[SNTRUP761.CIPHERTEXT_LENGTH - 1]));
        assertThrows(GeneralSecurityException.class, () -> sntrup.decapsulate(new byte[SNTRUP761.CIPHERTEXT_LENGTH + 1]));
    }

    @Test
    public void decapsulateBeforeKeyGenFails() {
        assertThrows(GeneralSecurityException.class,
                () -> new SNTRUP761().decapsulate(new byte[SNTRUP761.CIPHERTEXT_LENGTH]));
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void encapsulateRejectsPublicKeyOfWrongLength() {
        assertThrows(GeneralSecurityException.class,
                () -> SNTRUP761.encapsulate(new byte[SNTRUP761.PUBLIC_KEY_LENGTH - 1]));
    }

    /** Without Bouncy Castle the class still loads, and fails with a checked exception rather than a linkage error. */
    @Test
    @EnabledIf(SNTRUP.UNSUPPORTED)
    public void failsCleanlyWithoutBouncyCastle() {
        assertThrows(GeneralSecurityException.class, () -> new SNTRUP761().generateKeyPair());
        assertThrows(GeneralSecurityException.class, () -> SNTRUP761.encapsulate(new byte[SNTRUP761.PUBLIC_KEY_LENGTH]));
    }
}
