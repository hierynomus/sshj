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

import java.security.GeneralSecurityException;

/**
 * The client side of the post-quantum KEM in a hybrid key exchange (see {@link AbstractHybridX25519}): one
 * ephemeral key pair per key exchange, whose raw public key goes to the server, and the decapsulation of the
 * ciphertext the server sends back.
 */
interface HybridKEM {

    /** Length in bytes of the raw public key sent to the server. */
    int getPublicKeyLength();

    /** Length in bytes of the ciphertext the server replies with. */
    int getCiphertextLength();

    /**
     * Generates the ephemeral key pair.
     *
     * @return the raw public key, {@link #getPublicKeyLength()} bytes
     */
    byte[] generateKeyPair() throws GeneralSecurityException;

    /**
     * Decapsulates the server's ciphertext with the private key of {@link #generateKeyPair()}.
     *
     * @param ciphertext the ciphertext, {@link #getCiphertextLength()} bytes
     * @return the shared secret
     */
    byte[] decapsulate(byte[] ciphertext) throws GeneralSecurityException;
}
