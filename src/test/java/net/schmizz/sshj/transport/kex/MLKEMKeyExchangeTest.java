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
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SecurityProfile;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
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

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Verifies the standalone ML-KEM wire format in draft-harrison-sshm-mlkem-03. */
class MLKEMKeyExchangeTest {

    private static final String V_C = "SSH-2.0-client";
    private static final String V_S = "SSH-2.0-server";
    private static final byte[] I_C = {20, 1, 2};
    private static final byte[] I_S = {20, 3, 4};

    @ParameterizedTest
    @EnumSource(Variant.class)
    void usesRawMlKemKeysAndTheSshStringSharedSecret(Variant variant) throws Exception {
        assertEquals(variant.name, variant.factory.getName());
        final Exchange exchange = new Exchange(variant);
        final SshjKEM.Encapsulated peer = encapsulateWithHighBitSet(variant.parameterSet, exchange.clientPublicKey);
        final byte[] ciphertext = peer.getCiphertext();
        final byte[] k = peer.getSharedSecret();
        assertEquals(variant.ciphertextLength, ciphertext.length);
        assertEquals(32, k.length);

        final byte[] expectedH = MessageDigest.getInstance(variant.hashAlgorithm).digest(sshStrings(
                V_C.getBytes(US_ASCII), V_S.getBytes(US_ASCII), I_C, I_S,
                exchange.hostKeyBlob, exchange.clientPublicKey, ciphertext, k));
        final Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(exchange.hostKey.getPrivate());
        signer.update(expectedH);
        final byte[] signature = sshStrings("ssh-ed25519".getBytes(US_ASCII), signer.sign());

        assertTrue(exchange.client.next(Message.KEXDH_31, exchange.reply(ciphertext, signature)));
        assertArrayEquals(expectedH, exchange.client.getH());
        final Buffer.PlainBuffer actualK = new Buffer.PlainBuffer();
        exchange.client.putSharedSecret(actualK);
        assertArrayEquals(sshStrings(k), actualK.getCompactData());
    }

    @Test
    void rejectsWrongCiphertextLengthBeforeDecapsulation() throws Exception {
        final Variant variant = Variant.P768;
        final Exchange exchange = new Exchange(variant);
        final SSHPacket reply = exchange.reply(new byte[variant.ciphertextLength - 1], new byte[0]);
        final SshjKEM kem = mock(SshjKEM.class);

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.getKEM("ML-KEM")).thenReturn(kem);
            final TransportException failure = assertThrows(TransportException.class,
                    () -> exchange.client.next(Message.KEXDH_31, reply));
            assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, failure.getDisconnectReason());
            verifyNoInteractions(kem);
        }
    }

    @ParameterizedTest
    @EnumSource(SecurityProfile.class)
    void standaloneMethodsRequireOptIn(SecurityProfile profile) {
        assumeTrue(profile != SecurityProfile.POST_QUANTUM
                        || MLKEM768X25519SHA256.isSupported() || SNTRUP761X25519SHA512.isSupported(),
                "The POST_QUANTUM profile requires an X25519 hybrid");
        final List<Factory.Named<KeyExchange>> defaults = profile.getKeyExchangeFactories();
        for (Variant variant : Variant.values()) {
            assertFalse(defaults.stream().anyMatch(factory -> variant.name.equals(factory.getName())));
        }
    }

    @Test
    void factoryReportsWhenTheKemServiceIsUnavailable() {
        final MLKEMKeyExchange.Factory768 factory = new MLKEMKeyExchange.Factory768();
        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            securityUtils.when(() -> SecurityUtils.isAlgorithmAvailable("KeyPairGenerator", "ML-KEM-768"))
                    .thenReturn(true);
            securityUtils.when(() -> SecurityUtils.isAlgorithmAvailable("KeyFactory", "ML-KEM-768"))
                    .thenReturn(true);
            securityUtils.when(() -> SecurityUtils.isAlgorithmAvailable("MessageDigest", "SHA-256"))
                    .thenReturn(true);
            assertFalse(factory.isSupported());
            assertThrows(IllegalStateException.class, factory::create);
        }
    }

    private static SshjKEM.Encapsulated encapsulateWithHighBitSet(MLKEM.ParameterSet parameterSet, byte[] publicKey)
            throws GeneralSecurityException {
        // A positive mpint would add a sign byte to this secret, unlike an SSH string.
        for (int attempt = 0; attempt < 64; attempt++) {
            final SshjKEM.Encapsulated peer = MLKEM.encapsulate(parameterSet, publicKey);
            if (peer.getSharedSecret()[0] < 0) {
                return peer;
            }
        }
        throw new AssertionError("Could not generate an ML-KEM shared secret with its high bit set");
    }

    private static byte[] sshStrings(byte[]... fields) {
        final int length = Arrays.stream(fields).mapToInt(field -> Integer.BYTES + field.length).sum();
        final ByteBuffer encoded = ByteBuffer.allocate(length);
        for (byte[] field : fields) {
            encoded.putInt(field.length).put(field);
        }
        return encoded.array();
    }

    private static final class Exchange {
        private final KeyExchange client;
        private final KeyPair hostKey;
        private final byte[] hostKeyBlob;
        private final byte[] clientPublicKey;

        private Exchange(Variant variant) throws Exception {
            assumeTrue(variant.parameterSet.isSupported(), "Requires an ML-KEM provider");
            client = variant.factory.create();
            hostKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            final Buffer.PlainBuffer keyBuffer = new Buffer.PlainBuffer();
            KeyType.ED25519.putPubKeyIntoBuffer(hostKey.getPublic(), keyBuffer);
            hostKeyBlob = keyBuffer.getCompactData();

            final Transport transport = mock(Transport.class);
            final Config config = mock(Config.class);
            when(transport.getConfig()).thenReturn(config);
            when(config.getRandomFactory()).thenReturn(new JCERandom.Factory());
            when(transport.getHostKeyAlgorithm()).thenReturn(KeyAlgorithms.EdDSA25519().create());

            client.init(transport, V_S, V_C, I_S, I_C);
            final ArgumentCaptor<SSHPacket> outgoing = ArgumentCaptor.forClass(SSHPacket.class);
            verify(transport).write(outgoing.capture());
            final ByteBuffer packet = ByteBuffer.wrap(outgoing.getValue().getCompactData());
            assertEquals(30, Byte.toUnsignedInt(packet.get())); // SSH_MSG_KEX_KEM_INIT
            assertEquals(variant.publicKeyLength, packet.getInt());
            assertEquals(variant.publicKeyLength, packet.remaining());
            clientPublicKey = new byte[variant.publicKeyLength];
            packet.get(clientPublicKey);
        }

        private SSHPacket reply(byte[] ciphertext, byte[] signature) throws Buffer.BufferException {
            final byte[] payload = sshStrings(hostKeyBlob, ciphertext, signature);
            final byte[] wire = ByteBuffer.allocate(1 + payload.length).put((byte) 31).put(payload).array();
            final SSHPacket packet = new SSHPacket(wire);
            assertEquals(Message.KEXDH_31, packet.readMessageID());
            return packet;
        }
    }

    enum Variant {
        P512("mlkem512-sha256", new MLKEMKeyExchange.Factory512(), MLKEM.ParameterSet.MLKEM512, "SHA-256", 800, 768),
        P768("mlkem768-sha256", new MLKEMKeyExchange.Factory768(), MLKEM.ParameterSet.MLKEM768, "SHA-256", 1184, 1088),
        P1024("mlkem1024-sha384", new MLKEMKeyExchange.Factory1024(), MLKEM.ParameterSet.MLKEM1024, "SHA-384", 1568, 1568);

        private final String name;
        private final Factory.Named<KeyExchange> factory;
        private final MLKEM.ParameterSet parameterSet;
        private final String hashAlgorithm;
        private final int publicKeyLength;
        private final int ciphertextLength;

        Variant(String name, Factory.Named<KeyExchange> factory, MLKEM.ParameterSet parameterSet,
                String hashAlgorithm, int publicKeyLength, int ciphertextLength) {
            this.name = name;
            this.factory = factory;
            this.parameterSet = parameterSet;
            this.hashAlgorithm = hashAlgorithm;
            this.publicKeyLength = publicKeyLength;
            this.ciphertextLength = ciphertextLength;
        }
    }
}
