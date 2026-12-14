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
package com.hierynomus.sshj.transport.kex;

import com.hierynomus.sshj.SshdContainer;
import com.hierynomus.sshj.SshdContainer.SshdConfigBuilder;
import net.schmizz.sshj.Config;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.transport.kex.KeyExchange;
import net.schmizz.sshj.transport.kex.SNTRUP761X25519SHA512;
import net.schmizz.sshj.transport.verification.PromiscuousVerifier;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifies interop with a real OpenSSH server (10.x) for the post-quantum hybrid key exchange
 * {@code sntrup761x25519-sha512} (RFC 9941), under its RFC name and under the name
 * {@code sntrup761x25519-sha512@openssh.com} that OpenSSH has used since 8.5.
 *
 * <p>The container is built on Alpine&nbsp;3.22, whose {@code openssh} package is 10.0p1, which knows both names.
 * The {@code KexAlgorithms} line holds only these two, and sshj offers one at a time, so negotiation cannot fall
 * through to another key exchange.</p>
 */
@Testcontainers
public class SNTRUPHybridKexIntegrationTest {

    private static final String OPENSSH_10_BASE_IMAGE = "alpine:3.22";
    private static final String SNTRUP_KEX = "sntrup761x25519-sha512";
    private static final String SNTRUP_OPENSSH_KEX = "sntrup761x25519-sha512@openssh.com";

    /**
     * sshd_config without a {@code KexAlgorithms} line, as the first occurrence of an option wins; see
     * {@link MLKEMHybridKexIntegrationTest}.
     */
    private static final String SSHD_CONFIG_NO_KEX = ""
            + "PermitRootLogin yes\n"
            + "AuthorizedKeysFile .ssh/authorized_keys\n"
            + "Subsystem sftp /usr/lib/ssh/sftp-server\n"
            + "macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512\n"
            + "TrustedUserCAKeys /etc/ssh/trusted_ca_keys\n"
            + "Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n"
            + "LogLevel DEBUG2\n";

    @Container
    private static final SshdContainer sshd = SshdContainer.Builder.defaultBuilder()
            .withBaseImage(OPENSSH_10_BASE_IMAGE)
            .withSshdConfig(new SshdConfigBuilder(SSHD_CONFIG_NO_KEX)
                    .with("KexAlgorithms", SNTRUP_KEX + "," + SNTRUP_OPENSSH_KEX))
            .withAllKeys()
            .build();

    @ParameterizedTest
    @ValueSource(strings = {SNTRUP_KEX, SNTRUP_OPENSSH_KEX})
    public void shouldNegotiateSntrup761X25519Sha512WithOpenSsh10(String name) throws Throwable {
        assumeTrue(SNTRUP761X25519SHA512.isSupported(), "sntrup761 requires Bouncy Castle");
        final Factory.Named<KeyExchange> factory = SNTRUP_KEX.equals(name)
                ? new SNTRUP761X25519SHA512.Factory() : new SNTRUP761X25519SHA512.FactoryOpenSsh();
        final Config config = new DefaultConfig();
        config.setKeyExchangeFactories(Collections.singletonList(factory));

        final AtomicReference<String> negotiatedKex = new AtomicReference<>();
        try (SSHClient client = new SSHClient(config)) {
            client.addHostKeyVerifier(new PromiscuousVerifier());
            client.addAlgorithmsVerifier(algorithms -> {
                negotiatedKex.set(algorithms.getKeyExchangeAlgorithm());
                return true;
            });
            client.connect("127.0.0.1", sshd.getFirstMappedPort());

            client.authPublickey("sshj", "src/itest/resources/keyfiles/id_rsa_opensshv1");
            assertTrue(client.isAuthenticated(), "public-key auth should succeed over the hybrid KEX");
        }

        assertEquals(name, negotiatedKex.get(), "transport must have negotiated " + name + " with the OpenSSH 10 server");
    }
}
