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

import net.schmizz.sshj.transport.digest.Digest;

import java.security.GeneralSecurityException;

/** The X25519 component shared by the ML-KEM-768 and sntrup761 hybrids. */
abstract class HybridX25519KeyExchange extends HybridKeyExchange<Curve25519DH> {

    HybridX25519KeyExchange(String name, Digest digest, KeyExchangeKEM kem) {
        super(name, digest, kem, new Curve25519DH(), null, Curve25519DH.KEY_LENGTH);
    }

    @Override
    byte[] computeClassicalSecret(byte[] publicKey) throws GeneralSecurityException {
        final byte[] secret = classicalAgreement.computeSharedSecret(publicKey);
        // RFC 8731 requires rejecting an all-zero shared secret.
        int acc = 0;
        for (byte b : secret) {
            acc |= b & 0xff;
        }
        if (secret.length != Curve25519DH.KEY_LENGTH || acc == 0) {
            throw new GeneralSecurityException("Invalid X25519 shared secret");
        }
        return secret;
    }
}
