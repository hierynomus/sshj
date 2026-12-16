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
import net.schmizz.sshj.Config;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.common.SshjKEM;
import net.schmizz.sshj.transport.Transport;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.random.JCERandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.crypto.KeyAgreement;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.KeyFactory;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import static com.hierynomus.sshj.secg.SecgUtils.getEncoded;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Checks the NIST hybrid packet layout and exchange hash against RFC 10042, Sections 2.1 to 2.5. */
class MLKEMNistPHybridWireFormatTest {

    private static final String V_C = "SSH-2.0-client";
    private static final String V_S = "SSH-2.0-server";
    private static final byte[] I_C = { 20, 1, 2 };
    private static final byte[] I_S = { 20, 3, 4 };

    @ParameterizedTest
    @EnumSource(Variant.class)
    void verifiesWireFormatWithUncompressedServerPoint(Variant variant) throws Exception {
        verifyWireFormat(variant, false);
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void verifiesWireFormatWithCompressedServerPoint(Variant variant) throws Exception {
        verifyWireFormat(variant, true);
    }

    private static void verifyWireFormat(Variant variant, boolean compressed) throws Exception {
        variant.assumeSupported();
        final Exchange exchange = new Exchange(variant, variant.newClient());
        final PeerReply peer = exchange.makePeerReply(variant, compressed);

        final Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(exchange.hostKey.getPrivate());
        signer.update(peer.exchangeHash);
        final byte[] sshSignature = sshStrings("ssh-ed25519".getBytes(US_ASCII), signer.sign());

        assertTrue(exchange.client.next(Message.KEXDH_31, exchange.packet(peer.payload, sshSignature)));
        assertArrayEquals(peer.exchangeHash, exchange.client.getH());

        final Buffer.PlainBuffer sharedSecret = new Buffer.PlainBuffer();
        exchange.client.putSharedSecret(sharedSecret);
        assertArrayEquals(sshStrings(peer.sharedSecret), sharedSecret.getCompactData());
    }

    @Test
    void rejectsWrongReplyLengthBeforeDecapsulating() throws Exception {
        final Variant variant = Variant.P256;
        variant.assumeSupported();
        final Exchange exchange = new Exchange(variant, variant.newClient());
        final SshjKEM kem = mock(SshjKEM.class);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.getKEM("ML-KEM")).thenReturn(kem);
            final SSHPacket packet = exchange.packet(new byte[variant.ciphertextBytes], new byte[0]);
            final TransportException failure = assertThrows(TransportException.class,
                    () -> exchange.client.next(Message.KEXDH_31, packet));

            assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
            assertTrue(failure.getMessage().contains("S_REPLY length"));
            verifyNoInteractions(kem);
        }
    }

    @Test
    void decapsulationProviderFailureReportsKeyExchangeFailed() throws Exception {
        final Variant variant = Variant.P256;
        variant.assumeSupported();
        final Exchange exchange = new Exchange(variant, variant.newClient());
        final PeerReply peer = exchange.makePeerReply(variant, false);
        final IllegalStateException rejection = new IllegalStateException("Provider rejected decapsulation");
        final SshjKEM kem = mock(SshjKEM.class);
        when(kem.decapsulate(any(PrivateKey.class), any(byte[].class))).thenThrow(rejection);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.getKEM("ML-KEM")).thenReturn(kem);
            assertProviderFailure(exchange, peer, rejection);
        }
    }

    @Test
    void invalidServerPointReportsKeyExchangeFailed() throws Exception {
        final Variant variant = Variant.P256;
        variant.assumeSupported();
        final Exchange exchange = new Exchange(variant, variant.newClient());
        final PeerReply peer = exchange.makePeerReply(variant, false);
        peer.payload[variant.ciphertextBytes] = 0;

        final TransportException failure = assertThrows(TransportException.class,
                () -> exchange.client.next(Message.KEXDH_31, exchange.packet(peer.payload, new byte[0])));
        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
        assertInstanceOf(InvalidKeyException.class, failure.getCause());
    }

    @Test
    void hostKeyDecoderFailureReportsKeyExchangeFailed() throws Exception {
        final Variant variant = Variant.P256;
        variant.assumeSupported();
        final Exchange exchange = new Exchange(variant, variant.newClient());
        final PeerReply peer = exchange.makePeerReply(variant, false);
        final Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(exchange.hostKey.getPrivate());
        signer.update(peer.exchangeHash);
        final byte[] sshSignature = sshStrings("ssh-ed25519".getBytes(US_ASCII), signer.sign());
        final SSHPacket packet = exchange.packet(peer.payload, sshSignature);

        final NoSuchAlgorithmException rejection = new NoSuchAlgorithmException("Host key decoder is unavailable");
        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.getKeyFactory("Ed25519")).thenThrow(rejection);

            final TransportException failure = assertThrows(TransportException.class,
                    () -> exchange.client.next(Message.KEXDH_31, packet));
            assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
            assertSame(rejection, assertInstanceOf(SSHRuntimeException.class, failure.getCause()).getCause());
        }
    }

    private static void assertProviderFailure(Exchange exchange, PeerReply peer, IllegalStateException rejection)
            throws Buffer.BufferException {
        final SSHPacket packet = exchange.packet(peer.payload, new byte[0]);
        final TransportException failure = assertThrows(TransportException.class,
                () -> exchange.client.next(Message.KEXDH_31, packet));

        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
        assertSame(rejection, failure.getCause());
    }

    private static byte[] sshStrings(byte[]... fields) {
        final int length = Arrays.stream(fields).mapToInt(field -> Integer.BYTES + field.length).sum();
        final ByteBuffer buffer = ByteBuffer.allocate(length);
        for (byte[] field : fields) {
            buffer.putInt(field.length).put(field);
        }
        return buffer.array();
    }

    private static byte[] concat(byte[] first, byte[] second) {
        final byte[] result = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    private static final class Exchange {
        private final KeyExchange client;
        private final KeyPair hostKey;
        private final byte[] hostKeyBlob;
        private final byte[] cInit;

        private Exchange(Variant variant, KeyExchange client) throws Exception {
            this.client = client;
            hostKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            final Buffer.PlainBuffer hostKeyBuffer = new Buffer.PlainBuffer();
            KeyType.ED25519.putPubKeyIntoBuffer(hostKey.getPublic(), hostKeyBuffer);
            hostKeyBlob = hostKeyBuffer.getCompactData();

            final Transport transport = mock(Transport.class);
            final Config config = mock(Config.class);
            when(transport.getConfig()).thenReturn(config);
            when(config.getRandomFactory()).thenReturn(new JCERandom.Factory());
            when(transport.getHostKeyAlgorithm()).thenReturn(KeyAlgorithms.EdDSA25519().create());

            client.init(transport, V_S, V_C, I_S, I_C);
            final ArgumentCaptor<SSHPacket> outgoing = ArgumentCaptor.forClass(SSHPacket.class);
            verify(transport).write(outgoing.capture());

            final ByteBuffer init = ByteBuffer.wrap(outgoing.getValue().getCompactData());
            assertEquals(30, Byte.toUnsignedInt(init.get())); // SSH_MSG_KEX_HYBRID_INIT
            final int length = variant.publicKeyBytes + 1 + 2 * variant.fieldBytes;
            assertEquals(length, init.getInt(), "C_INIT SSH string length");
            assertEquals(length, init.remaining());
            cInit = new byte[length];
            init.get(cInit);
        }

        private PeerReply makePeerReply(Variant variant, boolean compressed) throws Exception {
            final int pointOffset = variant.publicKeyBytes;
            final int yOffset = pointOffset + 1 + variant.fieldBytes;
            assertEquals(0x04, Byte.toUnsignedInt(cInit[pointOffset]), "Uncompressed SEC 1 client point tag");
            final ECPoint clientPoint = new ECPoint(
                    new BigInteger(1, Arrays.copyOfRange(cInit, pointOffset + 1, yOffset)),
                    new BigInteger(1, Arrays.copyOfRange(cInit, yOffset, cInit.length)));
            final byte[] clientKemKey = Arrays.copyOf(cInit, pointOffset);

            final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(variant.curve));
            final KeyPair serverKeyPair = generator.generateKeyPair();
            final ECPublicKey serverKey = (ECPublicKey) serverKeyPair.getPublic();
            final PublicKey clientKey = KeyFactory.getInstance("EC")
                    .generatePublic(new ECPublicKeySpec(clientPoint, serverKey.getParams()));
            final KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(serverKeyPair.getPrivate());
            agreement.doPhase(clientKey, true);
            final byte[] classicalSecret = agreement.generateSecret();
            assertEquals(variant.fieldBytes, classicalSecret.length);

            final byte[] uncompressed = getEncoded(serverKey.getW(), serverKey.getParams().getCurve());
            final byte[] serverPoint = compressed ? Arrays.copyOf(uncompressed, 1 + variant.fieldBytes) : uncompressed;
            if (compressed) {
                serverPoint[0] = (byte) (serverKey.getW().getAffineY().testBit(0) ? 0x03 : 0x02);
            }

            // Select a real encapsulation whose combined K distinguishes SSH string encoding
            // from positive mpint encoding, which would add a leading zero to these bytes.
            final MessageDigest digest = MessageDigest.getInstance(variant.hash);
            for (int attempt = 0; attempt < 64; attempt++) {
                final SshjKEM.Encapsulated kem = MLKEM.encapsulate(variant.parameterSet, clientKemKey);
                assertEquals(variant.ciphertextBytes, kem.getCiphertext().length);
                assertEquals(32, kem.getSharedSecret().length);
                final byte[] k = digest.digest(concat(kem.getSharedSecret(), classicalSecret));
                if (k[0] < 0) {
                    final byte[] sReply = concat(kem.getCiphertext(), serverPoint);
                    final byte[] h = digest.digest(sshStrings(V_C.getBytes(US_ASCII), V_S.getBytes(US_ASCII),
                            I_C, I_S, hostKeyBlob, cInit, sReply, k));
                    return new PeerReply(sReply, k, h);
                }
            }
            throw new AssertionError("Could not generate an exchange hash fixture with a high-bit-set K");
        }

        private SSHPacket packet(byte[] sReply, byte[] signature) throws Buffer.BufferException {
            final byte[] payload = sshStrings(hostKeyBlob, sReply, signature);
            final SSHPacket packet = new SSHPacket(concat(new byte[] { 31 }, payload));
            assertEquals(Message.KEXDH_31, packet.readMessageID());
            return packet;
        }
    }

    private static final class PeerReply {
        private final byte[] payload;
        private final byte[] sharedSecret;
        private final byte[] exchangeHash;

        private PeerReply(byte[] payload, byte[] sharedSecret, byte[] exchangeHash) {
            this.payload = payload;
            this.sharedSecret = sharedSecret;
            this.exchangeHash = exchangeHash;
        }
    }

    enum Variant {
        P256(MLKEM.ParameterSet.MLKEM768, new MLKEMNistPHybrid.Factory256(), "secp256r1", "SHA-256", 1184, 1088, 32),
        P384(MLKEM.ParameterSet.MLKEM1024, new MLKEMNistPHybrid.Factory384(), "secp384r1", "SHA-384", 1568, 1568, 48);

        private final MLKEM.ParameterSet parameterSet;
        private final net.schmizz.sshj.common.Factory.Named<KeyExchange> factory;
        private final String curve;
        private final String hash;
        private final int publicKeyBytes;
        private final int ciphertextBytes;
        private final int fieldBytes;

        Variant(MLKEM.ParameterSet parameterSet, net.schmizz.sshj.common.Factory.Named<KeyExchange> factory,
                String curve, String hash, int publicKeyBytes, int ciphertextBytes, int fieldBytes) {
            this.parameterSet = parameterSet;
            this.factory = factory;
            this.curve = curve;
            this.hash = hash;
            this.publicKeyBytes = publicKeyBytes;
            this.ciphertextBytes = ciphertextBytes;
            this.fieldBytes = fieldBytes;
        }

        private KeyExchange newClient() {
            return factory.create();
        }

        private void assumeSupported() {
            assumeTrue(parameterSet.isSupported() && ECDH.isSupported(curve),
                    () -> "Requires cryptographic providers for " + factory.getName());
        }
    }
}
