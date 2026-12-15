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
package net.schmizz.sshj.common;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;

/** The OpenSSH composite public key and the two seeds stored in openssh-key-v1. */
public final class MLDSA44Ed25519 {
    public static final String JCA_NAME = "MLDSA44-Ed25519-SHA512";
    // IANA id-MLDSA44-Ed25519-SHA512. Earlier BC drafts used a different OID.
    private static final String OID = "1.3.6.1.5.5.7.6.39";
    private static final int MLDSA_PUBLIC_SIZE = 1312;
    private static final int PUBLIC_SIZE = MLDSA_PUBLIC_SIZE + 32;
    private static final int SEED_SIZE = 32;

    // Providers are registered for the whole JVM, but classes are found per class loader: a registered Bouncy Castle
    // does not mean that the class loader of SSHJ can link the Bouncy Castle classes Codec uses.
    private static final boolean LINKABLE = probe();

    private MLDSA44Ed25519() {
    }

    private static boolean probe() {
        try {
            Codec.probe();
            return true;
        } catch (LinkageError e) {
            // Bouncy Castle absent, or without the classes Codec was written against (NoClassDefFoundError, or
            // ExceptionInInitializerError from initializing Codec).
            return false;
        }
    }

    public static boolean isSupported() {
        if (!LINKABLE || !SecurityUtils.isBouncyCastleRegistered()) {
            return false;
        }
        try {
            Provider provider = SecurityUtils.getKeyFactory(JCA_NAME).getProvider();
            return SecurityUtils.BOUNCY_CASTLE.equals(provider.getName())
                    && provider.getService("KeyFactory", OID) != null
                    && SecurityUtils.isAlgorithmAvailable("Signature", JCA_NAME);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static void requireSupport() throws NoSuchAlgorithmException {
        if (!isSupported()) {
            throw new NoSuchAlgorithmException(JCA_NAME + " requires a compatible Bouncy Castle provider");
        }
    }

    static PublicKey readPublicKey(Buffer<?> buf) throws GeneralSecurityException {
        if (!isSupported()) {
            // The signal KeyType.UNKNOWN gives: Buffer.readPublicKey() turns it into a BufferException, so whoever
            // lists keys (known_hosts, ssh-agent, a .pub file) skips this one, as before this type was known.
            throw new UnsupportedOperationException(JCA_NAME + " requires a compatible Bouncy Castle provider");
        }
        try {
            return Codec.decodePublic(readField(buf, PUBLIC_SIZE));
        } catch (IOException e) {
            throw new InvalidKeyException("Cannot decode composite public key", e);
        }
    }

    static void writePublicKey(PublicKey key, Buffer<?> buf) {
        if (!isSupported()) {
            throw new SSHRuntimeException(JCA_NAME + " requires a compatible Bouncy Castle provider");
        }
        buf.putBytes(Codec.encodePublic(key));
    }

    public static KeyPair readKeyPair(Buffer<?> buf, PublicKey publicKey) throws GeneralSecurityException, IOException {
        requireSupport();
        byte[] innerPublic = readField(buf, PUBLIC_SIZE);
        if (KeyType.fromKey(publicKey) != KeyType.MLDSA44_ED25519
                || !Arrays.equals(innerPublic, Codec.encodePublic(publicKey))) {
            throw new InvalidKeyException("Composite public keys in the OpenSSH key file do not match");
        }
        byte[] seeds = readField(buf, 2 * SEED_SIZE);
        try {
            return Codec.decodePair(seeds, innerPublic, publicKey);
        } finally {
            Arrays.fill(seeds, (byte) 0);
        }
    }

    private static byte[] readField(Buffer<?> buf, int length) throws IOException, InvalidKeyException {
        if (buf.readUInt32AsInt() != length) {
            throw new InvalidKeyException("Invalid composite key field length; expected " + length);
        }
        byte[] raw = new byte[length];
        buf.readRawBytes(raw);
        return raw;
    }

    // Keep references to BC classes out of the entry points that run without the optional dependency.
    private static final class Codec {
        private static final AlgorithmIdentifier ALG = new AlgorithmIdentifier(new ASN1ObjectIdentifier(OID));

        /**
         * Touches every Bouncy Castle class this codec needs, so that an absent or incompatible Bouncy Castle fails
         * here with a {@link LinkageError} (for example {@link NoClassDefFoundError}).
         */
        static void probe() {
            // Class literals resolve (and so load and link) the class, failing here if it is missing. Initializing
            // ALG has done the same for the two classes it is made of.
            Objects.requireNonNull(SubjectPublicKeyInfo.class);
            Objects.requireNonNull(ASN1BitString.class);
            Objects.requireNonNull(Ed25519PrivateKeyParameters.class);
            Objects.requireNonNull(Ed25519PublicKeyParameters.class);
            Objects.requireNonNull(CompositePrivateKey.class);
            Objects.requireNonNull(MLDSAPrivateKey.class);
            Objects.requireNonNull(MLDSAPublicKey.class);
            Objects.requireNonNull(MLDSAParameterSpec.class);
            Objects.requireNonNull(MLDSAPrivateKeySpec.class);
        }

        static PublicKey decodePublic(byte[] raw) throws IOException, GeneralSecurityException {
            SubjectPublicKeyInfo info = new SubjectPublicKeyInfo(ALG, raw);
            return SecurityUtils.getKeyFactory(JCA_NAME).generatePublic(new X509EncodedKeySpec(info.getEncoded()));
        }

        static byte[] encodePublic(PublicKey key) {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(key.getEncoded());
            byte[] raw = info.getPublicKeyData().getOctets();
            if (!ALG.equals(info.getAlgorithm()) || raw.length != PUBLIC_SIZE) {
                throw new IllegalArgumentException("Invalid composite public key encoding");
            }
            return raw;
        }

        static KeyPair decodePair(byte[] seeds, byte[] expectedPublic, PublicKey publicKey) throws GeneralSecurityException {
            byte[] mlSeed = Arrays.copyOfRange(seeds, 0, SEED_SIZE);
            byte[] edSeed = Arrays.copyOfRange(seeds, SEED_SIZE, 2 * SEED_SIZE);
            try {
                Provider bc = SecurityUtils.getKeyFactory(JCA_NAME).getProvider();
                KeyFactory mlFactory = KeyFactory.getInstance("ML-DSA-44", bc);
                MLDSAPrivateKey mlKey = (MLDSAPrivateKey) mlFactory.generatePrivate(
                        new MLDSAPrivateKeySpec(MLDSAParameterSpec.ml_dsa_44, mlSeed));
                byte[] edPublic = new Ed25519PrivateKeyParameters(edSeed, 0).generatePublicKey().getEncoded();
                if (!Arrays.equals(mlKey.getPublicKey().getPublicData(), Arrays.copyOf(expectedPublic, MLDSA_PUBLIC_SIZE))
                        || !Arrays.equals(edPublic, Arrays.copyOfRange(expectedPublic, MLDSA_PUBLIC_SIZE, PUBLIC_SIZE))) {
                    throw new InvalidKeyException("Composite public key does not match its private seeds");
                }

                PrivateKey edKey = Ed25519KeyFactory.getPrivateKey(edSeed);
                return new KeyPair(publicKey, new CompositePrivateKey(ALG.getAlgorithm(), mlKey, edKey));
            } finally {
                Arrays.fill(mlSeed, (byte) 0);
                Arrays.fill(edSeed, (byte) 0);
            }
        }
    }
}
