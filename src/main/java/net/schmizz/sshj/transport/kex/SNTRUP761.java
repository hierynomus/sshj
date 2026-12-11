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

/**
 * The Streamlined NTRU Prime KEM sntrup761 (NTRU Prime round&nbsp;3), as used by {@code sntrup761x25519-sha512}.
 * Provides client-side key generation and decapsulation, as well as server-side encapsulation (used by the unit
 * tests).
 *
 * <p>Only Bouncy Castle implements sntrup761, through its lightweight API, so this needs Bouncy Castle on the
 * classpath; {@link #isAvailable()} tells whether it is. This class refers to no Bouncy Castle types, so it loads
 * without Bouncy Castle; {@link SNTRUP761Impl} does the work.</p>
 *
 * <p>The byte sizes are:</p>
 * <ul>
 *   <li>Public key: {@value #PUBLIC_KEY_LENGTH} bytes</li>
 *   <li>Ciphertext: {@value #CIPHERTEXT_LENGTH} bytes</li>
 *   <li>Shared secret: {@value #SHARED_SECRET_LENGTH} bytes</li>
 * </ul>
 */
public final class SNTRUP761 implements KeyExchangeKEM {

    /** Length in bytes of an sntrup761 public key. */
    public static final int PUBLIC_KEY_LENGTH = 1158;

    /** Length in bytes of an sntrup761 ciphertext. */
    public static final int CIPHERTEXT_LENGTH = 1039;

    /** Length in bytes of the shared secret produced by sntrup761. */
    public static final int SHARED_SECRET_LENGTH = 32;

    private static final boolean AVAILABLE = probe();

    private SNTRUP761Impl impl;

    private static boolean probe() {
        try {
            SNTRUP761Impl.probe();
            return true;
        } catch (Throwable t) {
            // Bouncy Castle absent, or without the NTRU Prime classes this implementation was written against
            // (NoClassDefFoundError / LinkageError), or with other sizes: sntrup761 is unavailable.
            return false;
        }
    }

    /** Whether Bouncy Castle's sntrup761 is on the classpath. */
    public static boolean isAvailable() {
        return AVAILABLE;
    }

    @Override
    public int getPublicKeyLength() {
        return PUBLIC_KEY_LENGTH;
    }

    @Override
    public int getCiphertextLength() {
        return CIPHERTEXT_LENGTH;
    }

    /**
     * Generate an ephemeral sntrup761 key pair.
     *
     * @return the raw public key (length {@value #PUBLIC_KEY_LENGTH})
     * @throws GeneralSecurityException if Bouncy Castle's sntrup761 is not available
     */
    @Override
    public byte[] generateKeyPair() throws GeneralSecurityException {
        checkAvailable();
        impl = new SNTRUP761Impl();
        final byte[] publicKey = impl.generateKeyPair();
        if (publicKey.length != PUBLIC_KEY_LENGTH) {
            throw new GeneralSecurityException(
                    "Unexpected sntrup761 public key length " + publicKey.length + " (expected " + PUBLIC_KEY_LENGTH + ")");
        }
        return publicKey;
    }

    /**
     * Decapsulate a ciphertext received from the peer using the previously generated private key. As sntrup761
     * rejects implicitly, a corrupted ciphertext yields a different shared secret rather than an error.
     *
     * @param ciphertext peer ciphertext (must be exactly {@value #CIPHERTEXT_LENGTH} bytes)
     * @return the shared secret (length {@value #SHARED_SECRET_LENGTH})
     * @throws GeneralSecurityException if the ciphertext has an invalid length or no key pair has been generated
     */
    @Override
    public byte[] decapsulate(final byte[] ciphertext) throws GeneralSecurityException {
        if (impl == null) {
            throw new GeneralSecurityException("sntrup761 key pair has not been generated");
        }
        if (ciphertext == null || ciphertext.length != CIPHERTEXT_LENGTH) {
            throw new GeneralSecurityException("sntrup761 ciphertext length must be " + CIPHERTEXT_LENGTH + " bytes");
        }
        return impl.decapsulate(ciphertext);
    }

    /**
     * Server-side encapsulation against a peer public key. Used by the test suite to simulate a server response
     * without requiring an external SSH server.
     *
     * @param peerPublicKey peer public key (must be exactly {@value #PUBLIC_KEY_LENGTH} bytes)
     * @return the encapsulation result containing the ciphertext and the shared secret
     * @throws GeneralSecurityException if the peer public key has an invalid length or Bouncy Castle's sntrup761
     *                                  is not available
     */
    public static SshjKEM.Encapsulated encapsulate(final byte[] peerPublicKey) throws GeneralSecurityException {
        checkAvailable();
        if (peerPublicKey == null || peerPublicKey.length != PUBLIC_KEY_LENGTH) {
            throw new GeneralSecurityException("sntrup761 public key length must be " + PUBLIC_KEY_LENGTH + " bytes");
        }
        return SNTRUP761Impl.encapsulate(peerPublicKey);
    }

    private static void checkAvailable() throws GeneralSecurityException {
        if (!AVAILABLE) {
            throw new GeneralSecurityException("sntrup761 requires Bouncy Castle on the classpath");
        }
    }
}
