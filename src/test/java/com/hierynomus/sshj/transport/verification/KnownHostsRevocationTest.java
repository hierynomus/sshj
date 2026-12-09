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
package com.hierynomus.sshj.transport.verification;

import com.hierynomus.sshj.test.SshServerExtension;
import com.hierynomus.sshj.userauth.certificate.Certificate;
import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyFileUtil;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.verification.OpenSSHKnownHosts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A {@code @revoked} known_hosts entry means the key "must not ever be accepted" (sshd(8)): not because of another
 * entry, in another file, or through a certificate, whatever the order of the entries.
 */
public class KnownHostsRevocationTest {

    private static final String KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIRsJi92NJJTQwXHZiRiARoEy4n1jYsNTQePHFTSl7tG";

    private static final String CERTIFICATES = "src/itest/resources/keyfiles/certificates/";

    /** Certified for the host 127.0.0.1 by CA_rsa. */
    private static final String HOST_CERT = CERTIFICATES + "id_rsa_2048_pem_signed_by_rsa_host-cert.pub";

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    @TempDir
    public File tempDir;

    @Test
    public void acceptsTrustedKeyWhenAnotherHostIsRevoked() throws Exception {
        assertTrue(knownHosts("host1 " + KEY, "@revoked other-host " + KEY).verify("host1", 22, key()));
    }

    @Test
    public void revokedEntryBeforeTrustingEntryWins() throws Exception {
        assertFalse(knownHosts("@revoked host1 " + KEY, "host1 " + KEY).verify("host1", 22, key()));
    }

    @Test
    public void revokedEntryAfterTrustingEntryWins() throws Exception {
        assertFalse(knownHosts("host1 " + KEY, "@revoked host1 " + KEY).verify("host1", 22, key()));
    }

    @Test
    public void revokedForAllHostsWins() throws Exception {
        assertFalse(knownHosts("@revoked * " + KEY, "host1 " + KEY).verify("host1", 22, key()));
    }

    @Test
    public void revokedKeyIsNotOfferedAsAChangedKey() throws Exception {
        final OpenSSHKnownHosts acceptsChanges = new OpenSSHKnownHosts(
                new StringReader("@revoked host1 " + KEY + "\nhost1 ssh-ed25519 " + otherKeyBlob() + "\n")) {
            @Override
            protected boolean hostKeyChangedAction(String hostname, PublicKey key) {
                return true;
            }
        };

        assertFalse(acceptsChanges.verify("host1", 22, key()));
    }

    @Test
    public void acceptsHostCertificateOfTrustedCa() throws Exception {
        assertTrue(knownHosts("@cert-authority 127.0.0.1 " + ca()).verify("127.0.0.1", 22, hostCertificate()));
    }

    @Test
    public void revokedCaRejectsTheCertificatesItSigned() throws Exception {
        assertFalse(knownHosts("@cert-authority 127.0.0.1 " + ca(), "@revoked 127.0.0.1 " + ca())
                .verify("127.0.0.1", 22, hostCertificate()));
    }

    @Test
    public void revokedHostKeyRejectsItsCertificate() throws Exception {
        final Certificate<?> cert = hostCertificate();
        assertFalse(knownHosts("@cert-authority 127.0.0.1 " + ca(), "@revoked 127.0.0.1 " + keyLine(cert.getKey()))
                .verify("127.0.0.1", 22, cert));
    }

    @Test
    public void caKeyIsNotAcceptedAsAPlainHostKey() throws Exception {
        final OpenSSHKnownHosts knownHosts = knownHosts("@cert-authority 127.0.0.1 " + ca());
        final PublicKey caKey = new Buffer.PlainBuffer(hostCertificate().getSignatureKey()).readPublicKey();

        assertFalse(knownHosts.verify("127.0.0.1", 22, caKey));
    }

    @Test
    public void revocationInOneFileRejectsKeyTrustedByAnother() throws Exception {
        final String serverKey = keyLine(fixture.getServer().getKeyPairProvider().loadKeys(null).iterator().next().getPublic());
        final SSHClient client = fixture.setupDefaultClient(); // Also trusts the server key by fingerprint.
        client.loadKnownHosts(file("known_hosts", "@revoked * " + serverKey));
        client.loadKnownHosts(file("known_hosts2", "* " + serverKey));

        assertThrows(TransportException.class, () -> fixture.connectClient(client));
    }

    private OpenSSHKnownHosts knownHosts(String... lines) throws IOException {
        return new OpenSSHKnownHosts(new StringReader(String.join("\n", lines) + "\n"));
    }

    private File file(String name, String line) throws IOException {
        final File f = new File(tempDir, name);
        Files.write(f.toPath(), (line + "\n").getBytes(StandardCharsets.UTF_8));
        return f;
    }

    private static PublicKey key() throws Exception {
        return new Buffer.PlainBuffer(Base64.getDecoder().decode(KEY.split(" ")[1])).readPublicKey();
    }

    /** Another valid ed25519 key blob: the same key with its last byte changed. */
    private static String otherKeyBlob() {
        final byte[] blob = Base64.getDecoder().decode(KEY.split(" ")[1]);
        blob[blob.length - 1] ^= 0x01;
        return Base64.getEncoder().encodeToString(blob);
    }

    private static String ca() throws IOException {
        final String[] parts = new String(Files.readAllBytes(Paths.get(CERTIFICATES + "CA_rsa.pem.pub")), StandardCharsets.UTF_8)
                .trim().split(" ");
        return parts[0] + " " + parts[1];
    }

    private static Certificate<?> hostCertificate() throws IOException {
        try (FileReader reader = new FileReader(HOST_CERT)) {
            return (Certificate<?>) OpenSSHKeyFileUtil.initPubKey(reader).getPubKey();
        }
    }

    private static String keyLine(PublicKey key) {
        return KeyType.fromKey(key) + " " + Base64.getEncoder().encodeToString(new Buffer.PlainBuffer().putPublicKey(key).getCompactData());
    }
}
