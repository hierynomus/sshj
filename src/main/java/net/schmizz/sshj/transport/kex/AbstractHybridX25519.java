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

/**
 * Post-Quantum Traditional (PQ/T) hybrid SSH key exchange of a post-quantum KEM with X25519, as shared by
 * {@code mlkem768x25519-sha256} and {@code sntrup761x25519-sha512}. Both reuse the ECDH message flow of
 * RFC&nbsp;5656 and differ only in the KEM and the hash.
 *
 * <pre>
 * client -&gt; server: SSH_MSG_KEX_HYBRID_INIT (30)
 *   string  C_INIT = C_PK2 || C_PK1
 * server -&gt; client: SSH_MSG_KEX_HYBRID_REPLY (31)
 *   string  K_S, server's public host key
 *   string  S_REPLY = S_CT2 || S_PK1
 *   string  signature on the exchange hash
 * </pre>
 *
 * <p>{@code C_PK1} / {@code S_PK1} are 32-byte X25519 public keys, {@code C_PK2} the client's KEM public key and
 * {@code S_CT2} the server's KEM ciphertext. The shared secret is {@code K = HASH(K_PQ || K_CL)}, encoded as an SSH
 * {@code string} (not {@code mpint}) in both the exchange hash H and the session key derivation.</p>
 */
abstract class AbstractHybridX25519 extends KeyExchangeBase {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private final HybridKEM kem;
    private final Curve25519DH x25519 = new Curve25519DH();

    private byte[] cInit;

    private byte[] kEncoded;

    AbstractHybridX25519(Digest digest, HybridKEM kem) {
        super(digest);
        this.kem = kem;
    }

    @Override
    public void init(final Transport trans, final String V_S, final String V_C, final byte[] I_S, final byte[] I_C)
            throws GeneralSecurityException, TransportException {
        super.init(trans, V_S, V_C, I_S, I_C);
        digest.init();
        kEncoded = null;

        // Generate X25519 ephemeral key pair (C_PK1).
        x25519.init(null, trans.getConfig().getRandomFactory());
        final byte[] x25519PublicKey = x25519.getE();
        if (x25519PublicKey.length != Curve25519DH.KEY_LENGTH) {
            throw new GeneralSecurityException("Unexpected X25519 public key length");
        }

        // Generate the KEM ephemeral key pair (C_PK2).
        final byte[] kemPublicKey = kem.generateKeyPair();
        if (kemPublicKey == null || kemPublicKey.length != kem.getPublicKeyLength()) {
            throw new GeneralSecurityException("Unexpected KEM public key length");
        }

        // C_INIT is the concatenation C_PK2 || C_PK1.
        cInit = new byte[kem.getPublicKeyLength() + Curve25519DH.KEY_LENGTH];
        System.arraycopy(kemPublicKey, 0, cInit, 0, kem.getPublicKeyLength());
        System.arraycopy(x25519PublicKey, 0, cInit, kem.getPublicKeyLength(), Curve25519DH.KEY_LENGTH);

        log.debug("Sending SSH_MSG_KEX_HYBRID_INIT");
        trans.write(new SSHPacket(Message.KEXDH_INIT).putBytes(cInit));
    }

    @Override
    public boolean next(final Message msg, final SSHPacket packet)
            throws GeneralSecurityException, TransportException {
        if (msg != Message.KEXDH_31) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "Unexpected packet: " + msg);
        }

        log.debug("Received SSH_MSG_KEX_HYBRID_REPLY");
        final byte[] K_S;
        final byte[] sReply;
        final byte[] sig;
        try {
            K_S = packet.readBytes();
            sReply = packet.readBytes();
            sig = packet.readBytes();
            hostKey = new Buffer.PlainBuffer(K_S).readPublicKey();
        } catch (Buffer.BufferException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, "Invalid hybrid key exchange reply", e);
        }

        // S_REPLY = S_CT2 || S_PK1
        final int ciphertextLength = kem.getCiphertextLength();
        final int expectedLength = ciphertextLength + Curve25519DH.KEY_LENGTH;
        if (sReply.length != expectedLength) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "S_REPLY length must be " + expectedLength + " bytes but was " + sReply.length);
        }
        final byte[] sCt2 = new byte[ciphertextLength];
        final byte[] sPk1 = new byte[Curve25519DH.KEY_LENGTH];
        System.arraycopy(sReply, 0, sCt2, 0, ciphertextLength);
        System.arraycopy(sReply, ciphertextLength, sPk1, 0, Curve25519DH.KEY_LENGTH);

        // K_PQ: decapsulate the KEM ciphertext.
        final byte[] kPq;
        try {
            kPq = kem.decapsulate(sCt2);
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, "KEM decapsulation failed", e);
        }

        // K_CL: X25519 shared secret in raw byte form (NOT mpint), as required by the draft.
        final byte[] kCl;
        try {
            kCl = x25519.computeSharedSecret(sPk1);
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED, "X25519 key agreement failed", e);
        }

        // Per RFC 8731, an all-zero output indicates a low-order point and MUST be rejected.
        if (kCl.length != Curve25519DH.KEY_LENGTH || isAllZero(kCl)) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "Invalid X25519 shared secret");
        }

        // K = HASH(K_PQ || K_CL), encoded as a string in H and key derivation.
        digest.init();
        digest.update(kPq, 0, kPq.length);
        digest.update(kCl, 0, kCl.length);
        kEncoded = digest.digest();

        // Compute exchange hash H over: V_C, V_S, I_C, I_S, K_S, C_INIT, S_REPLY, K (as string).
        final Buffer.PlainBuffer hashBuffer = initializedBuffer()
                .putString(K_S)
                .putString(cInit)
                .putString(sReply)
                .putString(kEncoded);

        digest.init();
        digest.update(hashBuffer.array(), hashBuffer.rpos(), hashBuffer.available());
        H = digest.digest();

        // Verify the host key signature on H.
        final Signature signature = trans.getHostKeyAlgorithm().newSignature();
        if (hostKey instanceof Certificate<?>) {
            signature.initVerify(((Certificate<?>) hostKey).getKey());
        } else {
            signature.initVerify(hostKey);
        }
        signature.update(H, 0, H.length);
        if (!signature.verify(sig)) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "KeyExchange signature verification failed");
        }

        KexHostKeyCertificateVerifier.verify(trans, hostKey, K_S);

        return true;
    }

    /**
     * For PQ/T hybrid key exchanges, K is the hash of the concatenation of the two shared secrets and is encoded
     * as an SSH {@code string} (length-prefixed byte array), instead of the traditional {@code mpint} encoding used
     * by RFC&nbsp;4253 / RFC&nbsp;5656 / RFC&nbsp;8731 key exchanges.
     */
    @Override
    public void putSharedSecret(final Buffer.PlainBuffer buffer) {
        buffer.putString(kEncoded);
    }

    /**
     * Unsupported for hybrid PQ key exchanges. K is a fixed-length byte string (the hash of
     * {@code K_PQ || K_CL}) and is encoded on the wire as an SSH {@code string}, not as an {@code mpint}.
     * Callers that legitimately need the shared secret bytes for inclusion in the exchange hash or key
     * derivation MUST use {@link #putSharedSecret(Buffer.PlainBuffer)}.
     *
     * @throws UnsupportedOperationException always
     */
    @Override
    public BigInteger getK() {
        throw new UnsupportedOperationException(
                "K is a fixed-length string for hybrid KEX; use putSharedSecret(...)");
    }

    private static boolean isAllZero(final byte[] data) {
        int acc = 0;
        for (final byte b : data) {
            acc |= b & 0xff;
        }
        return acc == 0;
    }
}
