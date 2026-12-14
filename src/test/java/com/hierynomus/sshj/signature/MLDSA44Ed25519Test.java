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
package com.hierynomus.sshj.signature;

import com.hierynomus.sshj.common.KeyDecryptionFailedException;
import com.hierynomus.sshj.key.KeyAlgorithm;
import com.hierynomus.sshj.key.KeyAlgorithms;
import com.hierynomus.sshj.test.BouncyCastle;
import com.hierynomus.sshj.userauth.agent.AgentConnection;
import com.hierynomus.sshj.userauth.agent.AgentIdentity;
import com.hierynomus.sshj.userauth.agent.AgentProxy;
import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyFileUtil;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.SecurityProfile;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.MLDSA44Ed25519;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.signature.Signature;
import net.schmizz.sshj.transport.verification.OpenSSHKnownHosts;
import net.schmizz.sshj.userauth.keyprovider.KeyProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.KeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MLDSA44Ed25519Test {
    private static final String NAME = "ssh-mldsa44-ed25519";
    private static final byte[] MESSAGE = "sshj composite signing test".getBytes(StandardCharsets.UTF_8);

    private static Path resource(String name) throws Exception {
        return Paths.get(MLDSA44Ed25519Test.class.getResource("/keytypes/" + name).toURI());
    }

    private static Path fixture(String suffix) throws Exception {
        return resource("mldsa44-ed25519" + suffix);
    }

    private static String text(Path file) throws Exception {
        return new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
    }

    private static byte[] blobOf(Path publicKeyFile) throws Exception {
        return Base64.getDecoder().decode(text(publicKeyFile).split(" ")[1]);
    }

    private static byte[] publicBlob() throws Exception {
        return blobOf(fixture(".pub"));
    }

    /** The fields of a private key in openssh-key-v1: the bare public key, then both seeds. */
    private static Buffer.PlainBuffer privateFields(byte[] publicBlob, byte[] seeds) throws Exception {
        Buffer.PlainBuffer blob = new Buffer.PlainBuffer(publicBlob);
        blob.readString();
        return new Buffer.PlainBuffer().putBytes(blob.readBytes()).putBytes(seeds);
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void openSshPublicKeyRoundTrips() throws Exception {
        PublicKey key;
        try (Reader reader = Files.newBufferedReader(fixture(".pub"), StandardCharsets.US_ASCII)) {
            key = OpenSSHKeyFileUtil.initPubKey(reader).getPubKey();
        }
        assertEquals(KeyType.MLDSA44_ED25519, KeyType.fromKey(key));
        assertArrayEquals(publicBlob(), new Buffer.PlainBuffer().putPublicKey(key).getCompactData());
        assertEquals("40:95:3f:03:1c:47:52:4e:01:69:b7:30:1d:89:b5:94", SecurityUtils.getFingerprint(key));
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void derivesTheExampleKeyOfTheDraftFromItsSeeds() throws Exception {
        // draft-ietf-sshm-composite-sigs-01, "Example key": the fixture holds its public key, and its two seeds are
        // SHA512("Astride of a grave and a difficult birth"), the ML-DSA seed first.
        byte[] blob = blobOf(fixture("-draft-example.pub"));
        // The SSHFP record the draft gives for this key.
        assertEquals("2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928",
                String.format("%064x", new BigInteger(1, MessageDigest.getInstance("SHA-256").digest(blob))));
        PublicKey key = new Buffer.PlainBuffer(blob).readPublicKey();
        byte[] seeds = MessageDigest.getInstance("SHA-512")
                .digest("Astride of a grave and a difficult birth".getBytes(StandardCharsets.US_ASCII));

        PrivateKey privateKey = MLDSA44Ed25519.readKeyPair(privateFields(blob, seeds), key).getPrivate();
        assertEquals(KeyType.MLDSA44_ED25519, KeyType.fromKey(privateKey));

        // Each seed is held against its own half of the public key: one wrong bit in the ML-DSA seed, then one in
        // the Ed25519 seed.
        for (int offset : new int[]{0, 32}) {
            byte[] changed = seeds.clone();
            changed[offset] ^= 1;
            assertThrows(InvalidKeyException.class,
                    () -> MLDSA44Ed25519.readKeyPair(privateFields(blob, changed), key));
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void loadsPlainAndEncryptedOpenSshKeysAndRequiresBothSignatures() throws Exception {
        try (SSHClient ssh = new SSHClient()) {
            KeyProvider plain = ssh.loadKeys(fixture("").toString());
            KeyProvider encrypted = ssh.loadKeys(fixture("-encrypted").toString(), "sshj-test-passphrase");
            for (KeyProvider provider : new KeyProvider[]{plain, encrypted}) {
                PrivateKey key = provider.getPrivate();
                SignatureMLDSA44Ed25519 signer = new SignatureMLDSA44Ed25519();
                signer.initSign(key);
                signer.update(MESSAGE);
                byte[] sig = signer.sign();
                assertEquals(2484, sig.length);
                assertTrue(verifies(plain.getPublic(), sig));
                for (int offset : new int[]{0, 2420}) {
                    byte[] changed = sig.clone();
                    changed[offset] ^= 1;
                    assertFalse(verifies(plain.getPublic(), changed));
                }
            }
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void keyAlgorithmSignsWithTheTwoBareSignatures() throws Exception {
        KeyAlgorithm algorithm = KeyAlgorithms.MLDSA44Ed25519().create();
        assertEquals(NAME, algorithm.getKeyAlgorithm());
        assertEquals(KeyType.MLDSA44_ED25519, algorithm.getKeyFormat());
        assertEquals(NAME, new SignatureMLDSA44Ed25519.Factory().getName());
        try (SSHClient ssh = new SSHClient()) {
            KeyProvider provider = ssh.loadKeys(fixture("").toString());
            Signature signature = algorithm.newSignature();
            signature.initSign(provider.getPrivate());
            signature.update(MESSAGE);
            // What publickey authentication sends after the algorithm name: ML-DSA-44 (2420 bytes), then Ed25519
            // (64 bytes), with no frame of their own.
            byte[] blob = signature.encode(signature.sign());
            assertEquals(2484, blob.length);
            assertTrue(verifies(provider.getPublic(), blob));
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void rejectsIncorrectPassphrase() throws Exception {
        try (SSHClient ssh = new SSHClient()) {
            KeyProvider provider = ssh.loadKeys(fixture("-encrypted").toString(), "incorrect");
            assertThrows(KeyDecryptionFailedException.class, provider::getPrivate);
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void rejectsCompanionWhenEmbeddedPublicKeyDiffers() throws Exception {
        String publicLine = text(fixture(".pub"));
        byte[] changed = publicBlob();
        changed[changed.length - 1] ^= 1;
        String otherCompositeKey = NAME + " " + Base64.getEncoder().encodeToString(changed);
        String otherKeyType = text(resource("test_ed25519.pub"));
        String privateKey = text(fixture(""));
        try (SSHClient ssh = new SSHClient()) {
            assertEquals(KeyType.MLDSA44_ED25519, ssh.loadKeys(privateKey, publicLine, null).getType());
            for (String companion : new String[]{otherCompositeKey, otherKeyType}) {
                KeyProvider provider = ssh.loadKeys(privateKey, companion, null);
                SSHRuntimeException failure = assertThrows(SSHRuntimeException.class, provider::getPrivate);
                assertTrue(failure.getCause() instanceof InvalidKeyException);
            }
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void verifiesGoSshSignatureAndRejectsWrongNameOrLength() throws Exception {
        // golang.org/x/crypto/ssh signed MESSAGE with the OpenSSH fixture. The file contains ssh.Marshal(signature).
        byte[] packet = Base64.getMimeDecoder().decode(Files.readAllBytes(fixture(".sig.b64")));
        PublicKey key = new Buffer.PlainBuffer(publicBlob()).readPublicKey();
        assertTrue(verifiesPacket(key, packet));
        byte[] wrongAlgorithm = packet.clone();
        wrongAlgorithm[4] ^= 1;
        assertThrows(SSHRuntimeException.class, () -> verifiesPacket(key, wrongAlgorithm));
        Buffer.PlainBuffer buf = new Buffer.PlainBuffer(packet);
        buf.readString();
        byte[] sig = buf.readBytes();
        // Bouncy Castle can throw when the blob is shorter than the 2420-byte ML-DSA-44 signature.
        for (int length : new int[]{0, 2419, 2420, sig.length - 1, sig.length + 1}) {
            assertFalse(verifies(key, Arrays.copyOf(sig, length)), "Signature length " + length);
        }
    }

    private static boolean verifies(PublicKey key, byte[] sig) {
        return verifiesPacket(key, new Buffer.PlainBuffer().putString(NAME).putBytes(sig).getCompactData());
    }

    private static boolean verifiesPacket(PublicKey key, byte[] packet) {
        SignatureMLDSA44Ed25519 verifier = new SignatureMLDSA44Ed25519();
        verifier.initVerify(key);
        verifier.update(MESSAGE);
        return verifier.verify(packet);
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void rejectsWrongFieldLengthAndInconsistentPrivateSeeds() throws Exception {
        PublicKey key = new Buffer.PlainBuffer(publicBlob()).readPublicKey();
        assertThrows(GeneralSecurityException.class,
                () -> MLDSA44Ed25519.readKeyPair(privateFields(publicBlob(), new byte[64]), key));
        // The two public keys of the fixture with one byte less, and with one byte more: a key that is correct up
        // to its length, which has to be 1312 + 32 bytes.
        Buffer.PlainBuffer blob = new Buffer.PlainBuffer(publicBlob());
        blob.readString();
        byte[] publicKeys = blob.readBytes();
        for (int length : new int[]{publicKeys.length - 1, publicKeys.length + 1}) {
            byte[] field = Arrays.copyOf(publicKeys, length);
            assertThrows(SSHRuntimeException.class, () ->
                    new Buffer.PlainBuffer().putString(NAME).putBytes(field).readPublicKey());
        }
    }

    @Test
    @DisabledIf(BouncyCastle.ABSENT)
    void ignoresBouncyCastleFromBeforeTheIanaOid() throws Exception {
        // Bouncy Castle 1.82 has the algorithm from before it was final, under a prototype OID: it makes signatures
        // of 2516 bytes, not 2484, and does not verify the signature of the fixture. This stand-in takes the place
        // of the registered provider, with the entries that version has for the algorithm.
        assertTrue(MLDSA44Ed25519.isSupported());
        Provider current = Security.getProvider(SecurityUtils.BOUNCY_CASTLE);
        Provider older = new Provider(current.getName(), "1.82", "entries of Bouncy Castle 1.82") {
            {
                put("KeyFactory.COMPOSITE", UnusedKeyFactory.class.getName());
                put("Alg.Alias.KeyFactory." + MLDSA44Ed25519.JCA_NAME, "COMPOSITE");
                put("Signature." + MLDSA44Ed25519.JCA_NAME, "never.loaded.Signature");
                put("Alg.Alias.Signature.2.16.840.1.114027.80.9.1.2", MLDSA44Ed25519.JCA_NAME);
            }
        };
        // Both go in at the place of the registered one, so that tests after this one find the same provider order.
        int position = Arrays.asList(Security.getProviders()).indexOf(current) + 1;
        Security.removeProvider(current.getName());
        try {
            Security.insertProviderAt(older, position);
            assertFalse(MLDSA44Ed25519.isSupported());
            assertFalse(SecurityProfile.DEFAULT.getKeyAlgorithms().stream().anyMatch(a -> NAME.equals(a.getName())));
            assertThrows(Buffer.BufferException.class, () -> new Buffer.PlainBuffer(publicBlob()).readPublicKey());
        } finally {
            Security.removeProvider(older.getName());
            Security.insertProviderAt(current, position);
        }
        assertTrue(MLDSA44Ed25519.isSupported());
    }

    @Test
    @EnabledIf(BouncyCastle.ABSENT)
    void reportsUnsupportedKeyWithoutOptionalProvider() throws Exception {
        assertFalse(MLDSA44Ed25519.isSupported());
        assertFalse(SecurityProfile.DEFAULT.getKeyAlgorithms().stream().anyMatch(a -> NAME.equals(a.getName())));
        // The checked exception of an unknown key type: whoever lists keys skips this one and carries on.
        assertThrows(Buffer.BufferException.class, () -> new Buffer.PlainBuffer(publicBlob()).readPublicKey());
    }

    @Test
    @EnabledIf(BouncyCastle.ABSENT)
    void keepsKnownHostsLineWithoutOptionalProvider(@TempDir Path dir) throws Exception {
        List<String> lines = Arrays.asList(
                "composite.example.com " + text(fixture(".pub")).trim(),
                "classic.example.com " + text(resource("test_ecdsa_nistp256.pub")).trim());
        Path file = Files.write(dir.resolve("known_hosts"), lines, StandardCharsets.US_ASCII);

        OpenSSHKnownHosts knownHosts = new OpenSSHKnownHosts(file.toFile());
        assertEquals(2, knownHosts.entries().size());
        assertInstanceOf(OpenSSHKnownHosts.BadHostEntry.class, knownHosts.entries().get(0));
        // Rewrites the file from the entries, as ConsoleKnownHostsVerifier does after adding a host.
        knownHosts.write();

        assertEquals(lines, Files.readAllLines(file, StandardCharsets.US_ASCII));
    }

    @Test
    @EnabledIf(BouncyCastle.ABSENT)
    void skipsAgentIdentityWithoutOptionalProvider() throws Exception {
        byte[] identities = new Buffer.PlainBuffer()
                .putByte((byte) 12) // SSH_AGENT_IDENTITIES_ANSWER
                .putUInt32(2)
                .putBytes(publicBlob()).putString("composite")
                .putBytes(blobOf(resource("test_ecdsa_nistp256.pub"))).putString("classic")
                .getCompactData();
        AgentProxy agent = new AgentProxy(agentAnswering(identities));

        List<AgentIdentity> usable = agent.getIdentities();

        assertEquals(1, usable.size());
        assertEquals("classic", usable.get(0).getComment());
    }

    private static AgentConnection agentAnswering(byte[] message) {
        InputStream answer = new ByteArrayInputStream(new Buffer.PlainBuffer().putBytes(message).getCompactData());
        OutputStream requests = new ByteArrayOutputStream();
        return new AgentConnection() {
            @Override
            public InputStream getInputStream() {
                return answer;
            }

            @Override
            public OutputStream getOutputStream() {
                return requests;
            }

            @Override
            public void close() {
            }
        };
    }

    @Test
    @EnabledIf(BouncyCastle.ABSENT)
    void ignoresRegisteredProviderWhoseClassesAreOutOfReach() throws Exception {
        // Providers are registered for the whole JVM, so in a container another class loader may have registered a
        // current Bouncy Castle while the class loader of SSHJ cannot see its classes. This stand-in gives the
        // provider registry the same entries, in a build that has no Bouncy Castle classes.
        Provider registryOnly = new Provider(SecurityUtils.BOUNCY_CASTLE, "1.87", "registry entries only") {
            {
                put("KeyFactory." + MLDSA44Ed25519.JCA_NAME, UnusedKeyFactory.class.getName());
                put("Alg.Alias.KeyFactory.1.3.6.1.5.5.7.6.39", MLDSA44Ed25519.JCA_NAME);
                put("Signature." + MLDSA44Ed25519.JCA_NAME, "never.loaded.Signature");
            }
        };
        assertTrue(Security.addProvider(registryOnly) > 0, "a provider of that name is already registered");
        try {
            assertTrue(SecurityUtils.isBouncyCastleRegistered());
            assertFalse(MLDSA44Ed25519.isSupported());
            assertFalse(SecurityProfile.DEFAULT.getKeyAlgorithms().stream().anyMatch(a -> NAME.equals(a.getName())));
            assertThrows(Buffer.BufferException.class, () -> new Buffer.PlainBuffer(publicBlob()).readPublicKey());
        } finally {
            Security.removeProvider(registryOnly.getName());
        }
    }

    /** Only has to exist for the provider registry; nothing asks it for a key. */
    public static final class UnusedKeyFactory extends KeyFactorySpi {
        @Override
        protected PublicKey engineGeneratePublic(KeySpec keySpec) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected PrivateKey engineGeneratePrivate(KeySpec keySpec) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected Key engineTranslateKey(Key key) {
            throw new UnsupportedOperationException();
        }
    }
}
