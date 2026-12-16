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

import net.schmizz.sshj.common.SshjKEM;

import java.security.GeneralSecurityException;

/** ML-KEM-768 key generation, encapsulation, and decapsulation as defined in FIPS 203. */
public final class MLKEM768 {

    /** Length in bytes of an ML-KEM-768 public key. */
    public static final int PUBLIC_KEY_LENGTH = 1184;

    /** Length in bytes of an ML-KEM-768 ciphertext. */
    public static final int CIPHERTEXT_LENGTH = 1088;

    /** Length in bytes of the shared secret produced by ML-KEM-768. */
    public static final int SHARED_SECRET_LENGTH = 32;

    private final MLKEM kem = new MLKEM(MLKEM.ParameterSet.MLKEM768);

    /** Returns the length in bytes of the raw ML-KEM-768 public key. */
    public int getPublicKeyLength() {
        return PUBLIC_KEY_LENGTH;
    }

    /** Returns the length in bytes of the ML-KEM-768 ciphertext. */
    public int getCiphertextLength() {
        return CIPHERTEXT_LENGTH;
    }

    /**
     * Generates an ephemeral key pair.
     *
     * @return the raw public key of length {@value #PUBLIC_KEY_LENGTH}
     * @throws GeneralSecurityException if the key cannot be generated or exported
     */
    public byte[] generateKeyPair() throws GeneralSecurityException {
        return kem.generateKeyPair();
    }

    /**
     * Decapsulates a ciphertext with the previously generated key pair.
     *
     * @param ciphertext peer ciphertext of length {@value #CIPHERTEXT_LENGTH}
     * @return the shared secret of length {@value #SHARED_SECRET_LENGTH}
     * @throws GeneralSecurityException if the ciphertext is invalid, decapsulation fails, or no key was generated
     */
    public byte[] decapsulate(byte[] ciphertext) throws GeneralSecurityException {
        return kem.decapsulate(ciphertext);
    }

    /**
     * Encapsulates a shared secret for the given raw public key.
     *
     * @param peerPublicKey peer public key of length {@value #PUBLIC_KEY_LENGTH}
     * @return the ciphertext and shared secret
     * @throws GeneralSecurityException if the peer public key is invalid or encapsulation fails
     */
    public static SshjKEM.Encapsulated encapsulate(byte[] peerPublicKey) throws GeneralSecurityException {
        return MLKEM.encapsulate(MLKEM.ParameterSet.MLKEM768, peerPublicKey);
    }
}
