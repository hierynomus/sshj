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

import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.digest.Digest;

import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/**
 * Client-side hybrid message layout and key derivation for RFC 9941 and RFC 10042.
 *
 * <pre>
 * SSH_MSG_KEX_HYBRID_INIT (30)
 *     string C_INIT = client KEM public key || client classical public key
 * SSH_MSG_KEX_HYBRID_REPLY (31)
 *     string server host key
 *     string S_REPLY = KEM ciphertext || server classical public key
 *     string signature on the exchange hash
 * </pre>
 *
 * <p>The hash of the fixed-width KEM secret followed by the classical shared secret is
 * encoded as an SSH string for both the exchange hash and session key derivation.</p>
 */
abstract class HybridKeyExchange<D extends DHBase> extends KEMKeyExchangeBase {

    final D classicalAgreement;
    private final AlgorithmParameterSpec classicalParameters;
    final int classicalPublicKeyLength;

    HybridKeyExchange(String name, Digest digest, KeyExchangeKEM kem, D classicalAgreement,
                      AlgorithmParameterSpec classicalParameters, int classicalPublicKeyLength) {
        super(name, digest, kem);
        this.classicalAgreement = classicalAgreement;
        this.classicalParameters = classicalParameters;
        this.classicalPublicKeyLength = classicalPublicKeyLength;
    }

    abstract byte[] computeClassicalSecret(byte[] publicKey) throws GeneralSecurityException;

    boolean acceptsClassicalPublicKeyLength(int length) {
        return length == classicalPublicKeyLength;
    }

    @Override
    byte[] createClientMessage() throws GeneralSecurityException {
        classicalAgreement.init(classicalParameters, trans.getConfig().getRandomFactory());
        final byte[] classicalPublicKey = classicalAgreement.getE();
        if (classicalPublicKey.length != classicalPublicKeyLength) {
            throw new GeneralSecurityException("Unexpected " + name + " classical public key length");
        }
        final byte[] kemPublicKey = generateKemPublicKey();

        // C_INIT = C_PK2 || C_PK1.
        final byte[] clientMessage = Arrays.copyOf(kemPublicKey, kemPublicKey.length + classicalPublicKey.length);
        System.arraycopy(classicalPublicKey, 0, clientMessage, kemPublicKey.length, classicalPublicKey.length);
        return clientMessage;
    }

    @Override
    byte[] computeSharedSecret(byte[] serverMessage) throws TransportException {
        // S_REPLY = S_CT2 || S_PK1.
        final int ciphertextLength = ciphertextLength();
        if (!acceptsClassicalPublicKeyLength(serverMessage.length - ciphertextLength)) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "Invalid " + name + " S_REPLY length: " + serverMessage.length);
        }
        final byte[] ciphertext = Arrays.copyOf(serverMessage, ciphertextLength);
        final byte[] classicalPublicKey = Arrays.copyOfRange(serverMessage, ciphertextLength,
                serverMessage.length);

        final byte[] kPq = decapsulate(ciphertext);
        final byte[] kCl;
        try {
            kCl = computeClassicalSecret(classicalPublicKey);
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, name + " key agreement failed", e);
        }

        // K = HASH(K_PQ || K_CL).
        digest.init();
        digest.update(kPq, 0, kPq.length);
        digest.update(kCl, 0, kCl.length);
        return digest.digest();
    }
}
