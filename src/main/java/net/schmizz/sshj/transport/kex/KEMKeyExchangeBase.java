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

import com.hierynomus.sshj.userauth.certificate.Certificate;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import net.schmizz.sshj.signature.Signature;
import net.schmizz.sshj.transport.Transport;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.digest.Digest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.security.GeneralSecurityException;

/** Client-side SSH packet handling and host authentication for KEM-based key exchanges. */
abstract class KEMKeyExchangeBase extends KeyExchangeBase {

    private final Logger log = LoggerFactory.getLogger(getClass());

    final String name;
    private final KeyExchangeKEM kem;

    private byte[] clientMessage;
    private byte[] sharedSecret;

    KEMKeyExchangeBase(String name, Digest digest, KeyExchangeKEM kem) {
        super(digest);
        this.name = name;
        this.kem = kem;
    }

    abstract byte[] createClientMessage() throws GeneralSecurityException;

    abstract byte[] computeSharedSecret(byte[] serverMessage) throws TransportException;

    final byte[] generateKemPublicKey() throws GeneralSecurityException {
        final byte[] key = kem.generateKeyPair();
        if (key == null || key.length != kem.getPublicKeyLength()) {
            throw new GeneralSecurityException("Unexpected " + name + " KEM public key length");
        }
        return key;
    }

    final int ciphertextLength() {
        return kem.getCiphertextLength();
    }

    final byte[] decapsulate(byte[] ciphertext) throws TransportException {
        try {
            return kem.decapsulate(ciphertext);
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, name + " KEM decapsulation failed", e);
        }
    }

    @Override
    public void init(Transport trans, String V_S, String V_C, byte[] I_S, byte[] I_C)
            throws GeneralSecurityException, TransportException {
        super.init(trans, V_S, V_C, I_S, I_C);
        digest.init();
        sharedSecret = null;
        clientMessage = createClientMessage();
        log.debug("Sending {} key exchange initialization", name);
        trans.write(new SSHPacket(Message.KEXDH_INIT).putBytes(clientMessage));
    }

    @Override
    public boolean next(Message msg, SSHPacket packet) throws GeneralSecurityException, TransportException {
        if (msg != Message.KEXDH_31) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, "Unexpected packet: " + msg);
        }

        log.debug("Received {} key exchange reply", name);
        final byte[] hostKeyBlob;
        final byte[] serverMessage;
        final byte[] signatureBlob;
        try {
            hostKeyBlob = packet.readBytes();
            serverMessage = packet.readBytes();
            signatureBlob = packet.readBytes();
            hostKey = new Buffer.PlainBuffer(hostKeyBlob).readPublicKey();
        } catch (Buffer.BufferException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, "Invalid " + name + " key exchange reply", e);
        }

        sharedSecret = computeSharedSecret(serverMessage);
        final Buffer.PlainBuffer hashBuffer = initializedBuffer()
                .putString(hostKeyBlob)
                .putString(clientMessage)
                .putString(serverMessage)
                .putString(sharedSecret);
        digest.init();
        digest.update(hashBuffer.array(), hashBuffer.rpos(), hashBuffer.available());
        H = digest.digest();

        final Signature signature = trans.getHostKeyAlgorithm().newSignature();
        if (hostKey instanceof Certificate<?>) {
            signature.initVerify(((Certificate<?>) hostKey).getKey());
        } else {
            signature.initVerify(hostKey);
        }
        signature.update(H, 0, H.length);
        if (!signature.verify(signatureBlob)) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "KeyExchange signature verification failed");
        }
        KexHostKeyCertificateVerifier.verify(trans, hostKey, hostKeyBlob);
        return true;
    }

    @Override
    public void putSharedSecret(Buffer.PlainBuffer buffer) {
        buffer.putString(sharedSecret);
    }

    /** @throws UnsupportedOperationException use {@link #putSharedSecret(Buffer.PlainBuffer)} */
    @Override
    public BigInteger getK() {
        throw new UnsupportedOperationException("K is an SSH string for " + name + "; use putSharedSecret(...)");
    }
}
