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

import com.hierynomus.sshj.key.KeyAlgorithms;
import com.hierynomus.sshj.test.MLKEM;
import com.hierynomus.sshj.test.SNTRUP;
import net.schmizz.sshj.Config;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.common.SshjKEM;
import net.schmizz.sshj.transport.Transport;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.digest.SHA512;
import net.schmizz.sshj.transport.random.JCERandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.condition.EnabledIf;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@link SNTRUP761X25519SHA512} against RFC 9941. The test plays the server: it computes K and the exchange hash H
 * on its own, as the RFC specifies them, and signs H with a real Ed25519 host key, so the client only completes the
 * key exchange if it computed the same H.
 */
public class SNTRUP761X25519SHA512Test {

    private static final String V_S = "SSH-2.0-server";
    private static final String V_C = "SSH-2.0-client";
    private static final byte[] I_S = {1};
    private static final byte[] I_C = {2};

    @Test
    public void factoriesHaveRfcAndOpenSshNames() {
        assertEquals("sntrup761x25519-sha512", new SNTRUP761X25519SHA512.Factory().getName());
        assertEquals("sntrup761x25519-sha512@openssh.com", new SNTRUP761X25519SHA512.FactoryOpenSsh().getName());
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void factoriesProduceFreshInstances() {
        for (Factory.Named<KeyExchange> factory : Arrays.<Factory.Named<KeyExchange>>asList(
                new SNTRUP761X25519SHA512.Factory(), new SNTRUP761X25519SHA512.FactoryOpenSsh())) {
            final KeyExchange first = factory.create();
            final KeyExchange second = factory.create();

            assertInstanceOf(SNTRUP761X25519SHA512.class, first);
            assertNotSame(first, second);
        }
    }

    @Test
    @EnabledIf(SNTRUP.UNSUPPORTED)
    public void factoriesRefuseToCreateWhenUnsupported() {
        assertThrows(IllegalStateException.class, () -> new SNTRUP761X25519SHA512.Factory().create());
        assertThrows(IllegalStateException.class, () -> new SNTRUP761X25519SHA512.FactoryOpenSsh().create());
    }

    @Test
    public void offeredAfterMlKemInDefaultConfigWhenSupported() {
        final List<String> expected = new ArrayList<>();
        if (MLKEM.isSupported()) {
            expected.add("mlkem768x25519-sha256");
        }
        if (SNTRUP.isSupported()) {
            expected.add("sntrup761x25519-sha512");
            expected.add("sntrup761x25519-sha512@openssh.com");
        }
        expected.add("curve25519-sha256");

        final List<String> names = new ArrayList<>();
        for (Factory.Named<KeyExchange> factory : new DefaultConfig().getKeyExchangeFactories()) {
            names.add(factory.getName());
        }
        assertEquals(expected, names.subList(0, expected.size()));
    }

    /** The shared secret of the test vector in RFC 9941, appendix A: K = SHA-512(sntrup761 key || X25519 key). */
    @Test
    public void sharedSecretMatchesRfcTestVector() {
        final byte[] kemKey = hex("2c0c5a36e67770b4d8ab389a92963acd1082383640be2d660802b817cfebb9be");
        final byte[] x25519Key = hex("9b737d41d6cfbb1256c58cad0a6ae2c9bf84a90a7291eb52e4c181c8d2447b56");
        final byte[] encoded = hex("00000040"
                + "425458446f22756304ded75a1f23fef9b18b36ebe0e6e260c3001263b0183f424907e6d822b3b76c6c3837b5"
                + "b41fb0d07635c757e65efbefcb5bc38a1a15a96d");

        final Buffer.PlainBuffer buffer = new Buffer.PlainBuffer().putString(sha512(kemKey, x25519Key));

        assertArrayEquals(encoded, buffer.getCompactData());
    }

    /** Q_C is the 1158-byte sntrup761 public key followed by the 32-byte X25519 public key. */
    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void clientInitIsSntrupPublicKeyFollowedByX25519PublicKey() throws Exception {
        final Transport trans = transport();
        new SNTRUP761X25519SHA512().init(trans, V_S, V_C, I_S, I_C);

        final SSHPacket init = sentPacket(trans);
        assertEquals(Message.KEXDH_INIT, init.readMessageID());
        final byte[] qC = init.readBytes();
        assertEquals(1190, qC.length);
        // Encapsulating against the leading part fails unless it is the sntrup761 public key.
        SNTRUP761.encapsulate(Arrays.copyOfRange(qC, 0, SNTRUP761.PUBLIC_KEY_LENGTH));
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void completesKeyExchangeWithExchangeHashOfRfc() throws Exception {
        final Server server = new Server();
        final SNTRUP761X25519SHA512 kex = server.client;

        assertTrue(kex.next(Message.KEXDH_31, server.reply(server.sReply)));

        assertArrayEquals(server.h, kex.getH());
        assertInstanceOf(SHA512.class, kex.getHash());
        // K is the 64-byte SHA-512 digest, encoded as a string, not an mpint.
        final Buffer.PlainBuffer sharedSecret = new Buffer.PlainBuffer();
        kex.putSharedSecret(sharedSecret);
        assertArrayEquals(new Buffer.PlainBuffer().putString(server.k).getCompactData(), sharedSecret.getCompactData());
        assertThrows(UnsupportedOperationException.class, kex::getK);
        // The order of the secrets matters.
        assertFalse(Arrays.equals(server.k, sha512(server.kCl, server.kPq)));
    }

    /** sntrup761 rejects implicitly, so a modified ciphertext only shows in the host key signature. */
    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void modifiedCiphertextFailsHostKeySignature() throws Exception {
        final Server server = new Server();
        final byte[] modified = server.sReply.clone();
        modified[0] ^= 1;

        final TransportException e = assertThrows(TransportException.class,
                () -> server.client.next(Message.KEXDH_31, server.reply(modified)));
        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, e.getDisconnectReason());
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void rejectsServerReplyOfWrongLength() throws Exception {
        final Server server = new Server();

        for (byte[] sReply : Arrays.asList(Arrays.copyOf(server.sReply, 1070), Arrays.copyOf(server.sReply, 1072))) {
            final TransportException e = assertThrows(TransportException.class,
                    () -> server.client.next(Message.KEXDH_31, server.reply(sReply)));
            assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, e.getDisconnectReason());
        }
    }

    @Test
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void reportsKeyExchangeFailureWhenTheHostKeyProviderIsUnavailable() throws Exception {
        final Server server = new Server();
        final SSHPacket reply = server.reply(server.sReply);
        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.getKeyFactory("Ed25519"))
                    .thenThrow(new NoSuchAlgorithmException("Test provider is unavailable"));

            final TransportException failure = assertThrows(TransportException.class,
                    () -> server.client.next(Message.KEXDH_31, reply));
            assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
        }
    }

    /**
     * The server side of a key exchange with a fresh client, which has sent its Q_C. Computes Q_S, K and H as
     * RFC 9941 specifies them, and signs H with an Ed25519 host key.
     */
    private static final class Server {
        final SNTRUP761X25519SHA512 client = new SNTRUP761X25519SHA512();
        final byte[] kS;
        final byte[] sReply;
        final byte[] kPq;
        final byte[] kCl;
        final byte[] k;
        final byte[] h;
        final byte[] signature;

        Server() throws Exception {
            final KeyPair hostKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            kS = new Buffer.PlainBuffer().putPublicKey(hostKey.getPublic()).getCompactData();

            final Transport trans = transport();
            when(trans.getHostKeyAlgorithm()).thenReturn(KeyAlgorithms.EdDSA25519().create());
            client.init(trans, V_S, V_C, I_S, I_C);
            final SSHPacket init = sentPacket(trans);
            init.readMessageID();
            final byte[] qC = init.readBytes();

            final SshjKEM.Encapsulated encapsulated =
                    SNTRUP761.encapsulate(Arrays.copyOfRange(qC, 0, SNTRUP761.PUBLIC_KEY_LENGTH));
            kPq = encapsulated.getSharedSecret();
            final Curve25519DH x25519 = new Curve25519DH();
            x25519.init(null, new JCERandom.Factory());
            x25519.computeK(Arrays.copyOfRange(qC, SNTRUP761.PUBLIC_KEY_LENGTH, qC.length));
            kCl = x25519.getSharedSecretBytes();

            sReply = new byte[SNTRUP761.CIPHERTEXT_LENGTH + Curve25519DH.KEY_LENGTH];
            System.arraycopy(encapsulated.getCiphertext(), 0, sReply, 0, SNTRUP761.CIPHERTEXT_LENGTH);
            System.arraycopy(x25519.getE(), 0, sReply, SNTRUP761.CIPHERTEXT_LENGTH, Curve25519DH.KEY_LENGTH);

            k = sha512(kPq, kCl);
            h = sha512(new Buffer.PlainBuffer()
                    .putString(V_C).putString(V_S).putString(I_C).putString(I_S)
                    .putString(kS).putString(qC).putString(sReply).putString(k)
                    .getCompactData());

            final Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(hostKey.getPrivate());
            signer.update(h);
            signature = new Buffer.PlainBuffer().putString("ssh-ed25519").putBytes(signer.sign()).getCompactData();
        }

        /** SSH_MSG_KEX_ECDH_REPLY with {@code qS}, positioned after the message id as the dispatcher leaves it. */
        SSHPacket reply(byte[] qS) throws Buffer.BufferException {
            final SSHPacket reply = new SSHPacket(Message.KEXDH_31).putBytes(kS).putBytes(qS).putBytes(signature);
            reply.readMessageID();
            return reply;
        }
    }

    private static Transport transport() {
        final Transport trans = mock(Transport.class);
        final Config config = mock(Config.class);
        when(trans.getConfig()).thenReturn(config);
        when(config.getRandomFactory()).thenReturn(new JCERandom.Factory());
        return trans;
    }

    private static SSHPacket sentPacket(Transport trans) throws Exception {
        final ArgumentCaptor<SSHPacket> packet = ArgumentCaptor.forClass(SSHPacket.class);
        verify(trans).write(packet.capture());
        return packet.getValue();
    }

    private static byte[] sha512(byte[]... parts) {
        final SHA512 digest = new SHA512();
        digest.init();
        for (byte[] part : parts) {
            digest.update(part, 0, part.length);
        }
        return digest.digest();
    }

    private static byte[] hex(String hex) {
        final byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return bytes;
    }
}
