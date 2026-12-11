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
package net.schmizz.sshj;

import com.hierynomus.sshj.signature.SignatureMLDSA;
import com.hierynomus.sshj.test.BouncyCastle;
import com.hierynomus.sshj.test.MLKEMX25519HybridSupport;
import com.hierynomus.sshj.test.SNTRUP;
import com.hierynomus.sshj.test.SshServerExtension;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.MLDSA44Ed25519;
import net.schmizz.sshj.transport.kex.MLKEMNistPHybrid;
import org.apache.sshd.common.kex.BuiltinDHFactories;
import org.apache.sshd.server.kex.DHGServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pins the algorithms of each {@link SecurityProfile}, so that changing one is a deliberate, reviewed change, and
 * checks that each profile can connect to a current server.
 */
public class SecurityProfileTest {

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    private static final String MLKEM_X25519_KEX = "mlkem768x25519-sha256";
    private static final String SNTRUP_KEX = "sntrup761x25519-sha512";
    private static final String SNTRUP_OPENSSH_KEX = "sntrup761x25519-sha512@openssh.com";

    @Test
    public void noArgumentConstructorUsesDefaultProfile() {
        assertSame(SecurityProfile.DEFAULT, new DefaultConfig().getSecurityProfile());
        assertEquals(names(new DefaultConfig(SecurityProfile.DEFAULT).getKeyExchangeFactories()),
                names(new DefaultConfig().getKeyExchangeFactories()));
    }

    @Test
    public void legacyKeepsEverything() {
        final DefaultConfig config = new DefaultConfig(SecurityProfile.LEGACY);

        assertEquals(withOptionalPostQuantum(true, "curve25519-sha256", "curve25519-sha256@libssh.org",
                        "diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384",
                        "ecdh-sha2-nistp256", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1",
                        "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
                        "diffie-hellman-group15-sha512", "diffie-hellman-group16-sha512",
                        "diffie-hellman-group17-sha512", "diffie-hellman-group18-sha512",
                        "diffie-hellman-group14-sha256@ssh.com", "diffie-hellman-group15-sha256",
                        "diffie-hellman-group15-sha256@ssh.com", "diffie-hellman-group15-sha384@ssh.com",
                        "diffie-hellman-group16-sha256", "diffie-hellman-group16-sha384@ssh.com",
                        "diffie-hellman-group16-sha512@ssh.com", "diffie-hellman-group18-sha512@ssh.com",
                        "ext-info-c"),
                names(config.getKeyExchangeFactories()));
        assertEquals(withOptionalPostQuantumKeys(),
                names(config.getKeyAlgorithms()).subList(0, withOptionalPostQuantumKeys().size()));
        assertTrue(names(config.getKeyAlgorithms()).containsAll(Arrays.asList("ssh-rsa", "ssh-dss")));
        assertTrue(names(config.getCipherFactories()).contains("aes128-cbc"));
        assertTrue(names(config.getMACFactories()).containsAll(Arrays.asList("hmac-sha1", "hmac-md5")));
    }

    @Test
    public void defaultOffersModernAlgorithms() {
        final DefaultConfig config = new DefaultConfig(SecurityProfile.DEFAULT);

        assertEquals(withOptionalPostQuantum(true, "curve25519-sha256", "curve25519-sha256@libssh.org",
                        "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
                        "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                        "diffie-hellman-group14-sha256", "ext-info-c"),
                names(config.getKeyExchangeFactories()));
        // No SHA-1 RSA signatures (ssh-rsa) and no DSA.
        assertEquals(withOptionalPostQuantumKeys(MODERN_KEY_ALGORITHMS), names(config.getKeyAlgorithms()));
        assertEquals(availableCiphers("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"),
                names(config.getCipherFactories()));
        assertEquals(Arrays.asList("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256", "hmac-sha2-512"), names(config.getMACFactories()));
    }

    @Test
    public void hardenedOffersOnlyStrongAlgorithms() {
        final DefaultConfig config = new DefaultConfig(SecurityProfile.HARDENED);

        assertEquals(withOptionalPostQuantum(false, "curve25519-sha256", "curve25519-sha256@libssh.org",
                        "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512", "ext-info-c"),
                names(config.getKeyExchangeFactories()));
        assertEquals(withOptionalPostQuantumKeys(MODERN_KEY_ALGORITHMS), names(config.getKeyAlgorithms()));
        assertEquals(availableCiphers("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com"), names(config.getCipherFactories()));
        assertEquals(Arrays.asList("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"),
                names(config.getMACFactories()));
    }

    @Test
    public void postQuantumOffersOnlyX25519Hybrids() {
        assumeTrue(postQuantumKexSupported(), POST_QUANTUM_KEX_REASON);
        assertEquals(withOptionalPostQuantum(false, "ext-info-c"),
                names(SecurityProfile.POST_QUANTUM.getKeyExchangeFactories()));
    }

    @Test
    public void postQuantumOffersOnlyPostQuantumKeyAlgorithms() {
        assumeTrue(postQuantumKexSupported(), POST_QUANTUM_KEX_REASON);
        assumeTrue(mlDsaSupported(), ML_DSA_REASON);
        final DefaultConfig config = new DefaultConfig(SecurityProfile.POST_QUANTUM);

        assertEquals(withOptionalPostQuantumKeys(), names(config.getKeyAlgorithms()));
        final DefaultConfig hardened = new DefaultConfig(SecurityProfile.HARDENED);
        assertEquals(names(hardened.getCipherFactories()), names(config.getCipherFactories()));
        assertEquals(names(hardened.getMACFactories()), names(config.getMACFactories()));
    }

    @Test
    public void postQuantumRefusesToFallBack() {
        assumeFalse(postQuantumKexSupported(), "Needs a runtime with neither ML-KEM nor sntrup761");
        final IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new DefaultConfig(SecurityProfile.POST_QUANTUM));
        assertTrue(e.getMessage().contains(MLKEM_X25519_KEX), e.getMessage());
        assertTrue(e.getMessage().contains(SNTRUP_KEX), e.getMessage());
    }

    @Test
    public void postQuantumRefusesClassicalKeysWithoutMlDsa() {
        assumeTrue(!mlDsaSupported(), "Needs a runtime without ML-DSA");
        final IllegalStateException e = assertThrows(IllegalStateException.class,
                SecurityProfile.POST_QUANTUM::getKeyAlgorithms);
        assertTrue(e.getMessage().contains("ssh-mldsa"), e.getMessage());
    }

    @ParameterizedTest
    @EnumSource(value = SecurityProfile.class, names = {"LEGACY", "DEFAULT", "HARDENED"})
    public void initAppliesTheProfileToAnyConfig(SecurityProfile profile) {
        // Start from a config with other algorithms, to see that init replaces them.
        final ConfigImpl config = new DefaultConfig(profile == SecurityProfile.LEGACY
                ? SecurityProfile.HARDENED : SecurityProfile.LEGACY);
        final DefaultConfig expected = new DefaultConfig(profile);

        profile.init(config);

        assertEquals(names(expected.getKeyExchangeFactories()), names(config.getKeyExchangeFactories()));
        assertEquals(names(expected.getKeyAlgorithms()), names(config.getKeyAlgorithms()));
        assertEquals(names(expected.getCipherFactories()), names(config.getCipherFactories()));
        assertEquals(names(expected.getMACFactories()), names(config.getMACFactories()));
    }

    @ParameterizedTest
    @EnumSource(value = SecurityProfile.class, names = {"LEGACY", "DEFAULT", "HARDENED"})
    public void connectsToCurrentServer(SecurityProfile profile) throws Exception {
        final SSHClient client = fixture.setupClient(new DefaultConfig(profile));
        fixture.connectClient(client);
        client.authPassword("test", "test");

        assertTrue(client.isAuthenticated());
    }

    @Test
    @EnabledIf(MLKEMX25519HybridSupport.SUPPORTED)
    @DisabledIf(value = BouncyCastle.ABSENT, disabledReason = BouncyCastle.REASON)
    public void postQuantumConnectsToServerOfferingMlKem() throws Exception {
        assumeTrue(mlDsaSupported(), ML_DSA_REASON);
        offerOnly(DHGServer.newFactory(BuiltinDHFactories.mlkem768x25519));

        final SSHClient client = fixture.setupClient(postQuantumWithClassicalHostKeys());
        final AtomicReference<String> negotiatedKex = new AtomicReference<>();
        client.addAlgorithmsVerifier(algorithms -> {
            negotiatedKex.set(algorithms.getKeyExchangeAlgorithm());
            return true;
        });
        fixture.connectClient(client);
        client.authPassword("test", "test");

        assertTrue(client.isAuthenticated());
        assertEquals(MLKEM_X25519_KEX, negotiatedKex.get());
    }

    @ParameterizedTest
    @ValueSource(strings = {SNTRUP_KEX, SNTRUP_OPENSSH_KEX})
    @DisabledIf(value = SNTRUP.UNSUPPORTED, disabledReason = SNTRUP.REASON)
    public void postQuantumConnectsToServerOfferingOnlySntrup(String name) throws Exception {
        assumeTrue(mlDsaSupported(), ML_DSA_REASON);
        offerOnly(DHGServer.newFactory(SNTRUP_KEX.equals(name)
                ? BuiltinDHFactories.sntrup761x25519 : BuiltinDHFactories.sntrup761x25519_openssh));

        final SSHClient client = fixture.setupClient(postQuantumWithClassicalHostKeys());
        final AtomicReference<String> negotiatedKex = new AtomicReference<>();
        client.addAlgorithmsVerifier(algorithms -> {
            negotiatedKex.set(algorithms.getKeyExchangeAlgorithm());
            return true;
        });
        fixture.connectClient(client);
        client.authPassword("test", "test");

        assertTrue(client.isAuthenticated());
        assertEquals(name, negotiatedKex.get());
    }

    @Test
    public void postQuantumDoesNotConnectToServerWithoutPostQuantumKex() throws Exception {
        assumeTrue(postQuantumKexSupported(), POST_QUANTUM_KEX_REASON);
        assumeTrue(mlDsaSupported(), ML_DSA_REASON);
        final List<org.apache.sshd.common.kex.KeyExchangeFactory> kex =
                new ArrayList<>(fixture.getServer().getKeyExchangeFactories());
        kex.removeIf(f -> f.getName().startsWith("mlkem") || f.getName().startsWith("sntrup"));
        fixture.getServer().setKeyExchangeFactories(kex);

        final SSHClient client = fixture.setupClient(postQuantumWithClassicalHostKeys());

        assertThrows(Exception.class, () -> fixture.connectClient(client));
        assertFalse(client.isAuthenticated());
    }

    @Test
    @EnabledIf(MLKEMX25519HybridSupport.SUPPORTED)
    @DisabledIf(value = BouncyCastle.ABSENT, disabledReason = BouncyCastle.REASON)
    public void postQuantumDoesNotConnectToServerWithoutMlDsaHostKey() throws Exception {
        assumeTrue(mlDsaSupported(), ML_DSA_REASON);
        // The key exchange would succeed, but the test server has only classical host keys.
        offerOnly(DHGServer.newFactory(BuiltinDHFactories.mlkem768x25519));

        final SSHClient client = fixture.setupClient(new DefaultConfig(SecurityProfile.POST_QUANTUM));

        assertThrows(Exception.class, () -> fixture.connectClient(client));
        assertFalse(client.isAuthenticated());
    }

    /**
     * Has the test server offer {@code factory} as its only post-quantum key exchange, ahead of its classical ones.
     * It implements ML-KEM and sntrup761 with Bouncy Castle.
     */
    private void offerOnly(org.apache.sshd.common.kex.KeyExchangeFactory factory) {
        final List<org.apache.sshd.common.kex.KeyExchangeFactory> kex =
                new ArrayList<>(fixture.getServer().getKeyExchangeFactories());
        kex.removeIf(f -> f.getName().startsWith("mlkem") || f.getName().startsWith("sntrup"));
        kex.add(0, factory);
        fixture.getServer().setKeyExchangeFactories(kex);
    }

    /** POST_QUANTUM with the host keys of HARDENED, as the test server (Apache MINA SSHD) has no ML-DSA host keys. */
    private static DefaultConfig postQuantumWithClassicalHostKeys() {
        final DefaultConfig config = new DefaultConfig(SecurityProfile.POST_QUANTUM);
        config.setKeyAlgorithms(SecurityProfile.HARDENED.getKeyAlgorithms());
        return config;
    }

    static final List<String> MODERN_KEY_ALGORITHMS = Collections.unmodifiableList(Arrays.asList(
            "ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519", "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com", "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp256",
            "rsa-sha2-512", "rsa-sha2-256",
            "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com"));

    /**
     * The given ciphers, in order, without those this runtime cannot provide: DefaultConfig drops a cipher it cannot
     * initialise, for example chacha20-poly1305 without Bouncy Castle. LEGACY lists every cipher and goes through the
     * same check, so it tells which are available.
     */
    static List<String> availableCiphers(String... ciphers) {
        final List<String> available = names(new DefaultConfig(SecurityProfile.LEGACY).getCipherFactories());
        final List<String> expected = new ArrayList<>(Arrays.asList(ciphers));
        expected.retainAll(available);
        return expected;
    }

    static final List<String> ML_DSA_KEY_ALGORITHMS = Collections.unmodifiableList(Arrays.asList(
            "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa-44"));

    static final String ML_DSA_REASON = "Requires an ML-DSA implementation (Bouncy Castle or the JDK's own)";

    static boolean mlDsaSupported() {
        return SignatureMLDSA.ParameterSet.MLDSA65.isSupported();
    }

    static final String COMPOSITE_KEY_ALGORITHM = "ssh-mldsa44-ed25519";

    /** The post-quantum key algorithms the runtime supports, then {@code rest}. */
    static List<String> withOptionalPostQuantumKeys(List<String> rest) {
        final List<String> expected = withOptionalPostQuantumKeys();
        expected.addAll(rest);
        return expected;
    }

    /** The ML-DSA key algorithms when the runtime supports them, then the composite one when it supports that. */
    static List<String> withOptionalPostQuantumKeys() {
        final List<String> expected = mlDsaSupported() ? new ArrayList<>(ML_DSA_KEY_ALGORITHMS) : new ArrayList<>();
        if (MLDSA44Ed25519.isSupported()) {
            expected.add(COMPOSITE_KEY_ALGORITHM);
        }
        return expected;
    }

    static final String POST_QUANTUM_KEX_REASON = "Requires ML-KEM or sntrup761 (Bouncy Castle, or ML-KEM in the JDK)";

    static boolean postQuantumKexSupported() {
        return MLKEMX25519HybridSupport.isSupported() || SNTRUP.isSupported();
    }

    /** The hybrid post-quantum key exchanges the runtime supports, then {@code rest}. */
    static List<String> withOptionalPostQuantum(boolean includeNistHybrids, String... rest) {
        final List<String> expected = new ArrayList<>();
        if (MLKEMX25519HybridSupport.isSupported()) {
            expected.add(MLKEM_X25519_KEX);
        }
        if (SNTRUP.isSupported()) {
            expected.add(SNTRUP_KEX);
            expected.add(SNTRUP_OPENSSH_KEX);
        }
        if (includeNistHybrids && MLKEMNistPHybrid.isSupported256()) {
            expected.add("mlkem768nistp256-sha256");
        }
        if (includeNistHybrids && MLKEMNistPHybrid.isSupported384()) {
            expected.add("mlkem1024nistp384-sha384");
        }
        expected.addAll(Arrays.asList(rest));
        return expected;
    }

    static List<String> names(List<? extends Factory.Named<?>> factories) {
        final List<String> names = new ArrayList<>();
        for (Factory.Named<?> factory : factories) {
            names.add(factory.getName());
        }
        return names;
    }
}
