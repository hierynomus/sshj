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
import com.hierynomus.sshj.userauth.certificate.Certificate;
import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyFileUtil;
import net.schmizz.sshj.Config;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import net.schmizz.sshj.transport.random.SingletonRandomFactory;
import net.schmizz.sshj.signature.Signature;
import net.schmizz.sshj.transport.Transport;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.digest.SHA256;
import net.schmizz.sshj.transport.random.JCERandom;
import net.schmizz.sshj.userauth.keyprovider.OpenSSHKeyFile;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.File;
import java.io.FileReader;
import java.math.BigInteger;
import java.security.PrivateKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Plays the server side of a {@code diffie-hellman-group-exchange-sha256} key exchange against {@link DHGexSHA256},
 * to check that an OpenSSH host certificate is validated on this key exchange as it is on the others. The server
 * proves possession of the certificate's own key, so only the certificate itself can make the exchange fail.
 */
public class DHGexHostCertificateTest {

    private static final String CERTIFICATES = "src/itest/resources/keyfiles/certificates/";

    /** Certified for the host 127.0.0.1 by the RSA CA. */
    private static final String KEY = "id_rsa_2048_pem_signed_by_rsa";

    private static final String HOST_CERT = KEY + "_host-cert.pub";

    private final Transport transport = mock(Transport.class);
    private final Config config = mock(Config.class);

    @BeforeEach
    public void setUp() {
        when(transport.getConfig()).thenReturn(config);
        when(transport.getRemoteHost()).thenReturn("127.0.0.1");
        when(transport.getHostKeyAlgorithm()).thenReturn(KeyAlgorithms.SSHRSA().create());
        when(config.getRandomFactory()).thenReturn(new SingletonRandomFactory(new JCERandom.Factory()));
        when(config.isVerifyHostKeyCertificates()).thenReturn(true);
    }

    @Test
    public void acceptsValidHostCertificate() throws Exception {
        final Certificate<?> cert = loadCertificate(HOST_CERT);

        assertTrue(exchange(rawKey(cert)));
    }

    @Test
    public void rejectsUserCertificate() throws Exception {
        // Same key and CA as the host certificate, but issued for a user with the principal "sshj". Make that the
        // host, so that only the certificate type is wrong.
        when(transport.getRemoteHost()).thenReturn("sshj");
        final TransportException e = assertThrows(TransportException.class,
                () -> exchange(rawKey(loadCertificate(KEY + "-cert.pub"))));

        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, e.getDisconnectReason());
        assertTrue(e.getMessage().contains("Not a host certificate"), e.getMessage());
    }

    @Test
    public void rejectsCertificateForAnotherHost() throws Exception {
        when(transport.getRemoteHost()).thenReturn("not-the-certified-host.example.com");

        final TransportException e = assertThrows(TransportException.class,
                () -> exchange(rawKey(loadCertificate(HOST_CERT))));

        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, e.getDisconnectReason());
        assertTrue(e.getMessage().contains("doesn't match any of the principals"), e.getMessage());
    }

    @Test
    public void rejectsCertificateWithoutValidCaSignature() throws Exception {
        final byte[] forged = rawKey(loadCertificate(HOST_CERT));
        // The last bytes are the CA's signature. The certified key, and so the exchange signature, is untouched.
        forged[forged.length - 1] ^= 0x01;

        final TransportException e = assertThrows(TransportException.class, () -> exchange(forged));

        assertEquals(DisconnectReason.KEY_EXCHANGE_FAILED, e.getDisconnectReason());
        assertTrue(e.getMessage().contains("certificate check failed"), e.getMessage());
    }

    @Test
    public void skipsCertificateCheckWhenDisabledInConfig() throws Exception {
        when(config.isVerifyHostKeyCertificates()).thenReturn(false);
        final byte[] forged = rawKey(loadCertificate(HOST_CERT));
        forged[forged.length - 1] ^= 0x01;

        assertTrue(exchange(forged));
    }

    /**
     * Runs the exchange to the end with a server that presents {@code hostKeyBlob} as its host key, and returns what
     * the client's last step answers.
     */
    private boolean exchange(final byte[] hostKeyBlob) throws Exception {
        final PrivateKey serverKey = loadPrivateKey();
        final byte[] clientVersion = "SSH-2.0-client".getBytes();
        final byte[] serverVersion = "SSH-2.0-server".getBytes();
        final byte[] clientKexInit = {1, 2, 3};
        final byte[] serverKexInit = {4, 5, 6};

        final DHGexSHA256 client = new DHGexSHA256();
        client.init(transport, "SSH-2.0-server", "SSH-2.0-client", serverKexInit, clientKexInit);

        final BigInteger p = DHGroupData.P14;
        final BigInteger g = DHGroupData.G;
        client.next(Message.KEXDH_31, received(new SSHPacket(Message.KEXDH_31).putMPInt(p).putMPInt(g)));

        final ArgumentCaptor<SSHPacket> sent = ArgumentCaptor.forClass(SSHPacket.class);
        verify(transport, org.mockito.Mockito.atLeastOnce()).write(sent.capture());
        final SSHPacket init = sent.getValue();
        init.readMessageID();
        final byte[] e = init.readBytes();

        final BigInteger y = new BigInteger(255, new java.security.SecureRandom());
        final BigInteger f = g.modPow(y, p);
        final BigInteger k = new BigInteger(e).modPow(y, p);

        final Buffer.PlainBuffer hashed = new Buffer.PlainBuffer()
                .putString("SSH-2.0-client")
                .putString("SSH-2.0-server")
                .putString(clientKexInit)
                .putString(serverKexInit)
                .putString(hostKeyBlob)
                .putUInt32(1024).putUInt32(2048).putUInt32(8192)
                .putMPInt(p).putMPInt(g)
                .putBytes(e).putBytes(f.toByteArray())
                .putMPInt(k);
        final SHA256 sha = new SHA256();
        sha.init();
        sha.update(hashed.array(), hashed.rpos(), hashed.available());
        final byte[] h = sha.digest();

        final Signature signature = KeyAlgorithms.SSHRSA().create().newSignature();
        signature.initSign(serverKey);
        signature.update(h, 0, h.length);
        final byte[] sig = new Buffer.PlainBuffer()
                .putString("ssh-rsa")
                .putBytes(signature.encode(signature.sign()))
                .getCompactData();

        return client.next(Message.KEX_DH_GEX_REPLY, received(new SSHPacket(Message.KEX_DH_GEX_REPLY)
                .putBytes(hostKeyBlob)
                .putBytes(f.toByteArray())
                .putBytes(sig)));
    }

    /** The transport hands a key exchange the packet with its message id already consumed. */
    private static SSHPacket received(final SSHPacket packet) throws Buffer.BufferException {
        packet.readMessageID();
        return packet;
    }

    private static Certificate<?> loadCertificate(final String name) throws Exception {
        try (FileReader reader = new FileReader(new File(CERTIFICATES + name))) {
            return (Certificate<?>) OpenSSHKeyFileUtil.initPubKey(reader).getPubKey();
        }
    }

    private static byte[] rawKey(final Certificate<?> cert) {
        return new Buffer.PlainBuffer().putPublicKey(cert).getCompactData();
    }

    private static PrivateKey loadPrivateKey() throws Exception {
        final OpenSSHKeyFile keyFile = new OpenSSHKeyFile();
        keyFile.init(new File(CERTIFICATES + KEY));
        return keyFile.getPrivate();
    }
}
