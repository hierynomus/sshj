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

import com.hierynomus.sshj.key.KeyAlgorithm;
import com.hierynomus.sshj.key.KeyAlgorithms;
import com.hierynomus.sshj.signature.SignatureMLDSA;
import com.hierynomus.sshj.transport.cipher.BlockCiphers;
import com.hierynomus.sshj.transport.cipher.ChachaPolyCiphers;
import com.hierynomus.sshj.transport.cipher.GcmCiphers;
import com.hierynomus.sshj.transport.cipher.StreamCiphers;
import com.hierynomus.sshj.transport.kex.DHGroups;
import com.hierynomus.sshj.transport.kex.ExtInfoClientFactory;
import com.hierynomus.sshj.transport.kex.ExtendedDHGroups;
import com.hierynomus.sshj.transport.mac.Macs;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.MLDSA44Ed25519;
import net.schmizz.sshj.transport.cipher.Cipher;
import net.schmizz.sshj.transport.kex.Curve25519SHA256;
import net.schmizz.sshj.transport.kex.DHGexSHA1;
import net.schmizz.sshj.transport.kex.DHGexSHA256;
import net.schmizz.sshj.transport.kex.ECDHNistP;
import net.schmizz.sshj.transport.kex.KeyExchange;
import net.schmizz.sshj.transport.kex.MLKEM768X25519SHA256;
import net.schmizz.sshj.transport.kex.MLKEMNistPHybrid;
import net.schmizz.sshj.transport.kex.SNTRUP761X25519SHA512;
import net.schmizz.sshj.transport.mac.MAC;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.ListIterator;
import java.util.Optional;

/**
 * Picks the algorithms a config offers, so that choosing between compatibility and strength is one decision rather
 * than a list of algorithm names. Pass one to {@link DefaultConfig#DefaultConfig(SecurityProfile)}, or apply one to any
 * {@link ConfigImpl} with {@link #init(ConfigImpl)}; {@link DefaultConfig#DefaultConfig()} uses {@link #DEFAULT}.
 * Anything a profile picks can still be changed with the setters of {@link ConfigImpl}.
 */
public enum SecurityProfile {

    /**
     * Everything sshj supports, including algorithms that are broken or deprecated, such as SHA-1 signatures
     * ({@code ssh-rsa}), DSA, {@code diffie-hellman-group1-sha1}, CBC modes, RC4 and MD5. Use it only to talk to old
     * servers or devices that support nothing better.
     */
    LEGACY {
        @Override
        public List<Factory.Named<KeyExchange>> getKeyExchangeFactories() {
            return withOptionalMlKemHybrids(
                    new Curve25519SHA256.Factory(),
                    new Curve25519SHA256.FactoryLibSsh(),
                    new DHGexSHA256.Factory(),
                    new ECDHNistP.Factory521(),
                    new ECDHNistP.Factory384(),
                    new ECDHNistP.Factory256(),
                    new DHGexSHA1.Factory(),
                    DHGroups.Group1SHA1(),
                    DHGroups.Group14SHA1(),
                    DHGroups.Group14SHA256(),
                    DHGroups.Group15SHA512(),
                    DHGroups.Group16SHA512(),
                    DHGroups.Group17SHA512(),
                    DHGroups.Group18SHA512(),
                    ExtendedDHGroups.Group14SHA256AtSSH(),
                    ExtendedDHGroups.Group15SHA256(),
                    ExtendedDHGroups.Group15SHA256AtSSH(),
                    ExtendedDHGroups.Group15SHA384AtSSH(),
                    ExtendedDHGroups.Group16SHA256(),
                    ExtendedDHGroups.Group16SHA384AtSSH(),
                    ExtendedDHGroups.Group16SHA512AtSSH(),
                    ExtendedDHGroups.Group18SHA512AtSSH());
        }

        @Override
        public List<Factory.Named<KeyAlgorithm>> getKeyAlgorithms() {
            final List<Factory.Named<KeyAlgorithm>> algorithms = modernKeyAlgorithms();
            algorithms.addAll(Arrays.<Factory.Named<KeyAlgorithm>>asList(
                    KeyAlgorithms.SSHRSACertV01(),
                    KeyAlgorithms.SSHDSSCertV01(),
                    KeyAlgorithms.SSHRSA(),
                    KeyAlgorithms.SSHDSA()));
            return algorithms;
        }

        @Override
        public List<Factory.Named<Cipher>> getCipherFactories() {
            return new LinkedList<>(Arrays.<Factory.Named<Cipher>>asList(
                    ChachaPolyCiphers.CHACHA_POLY_OPENSSH(),
                    BlockCiphers.AES128CBC(),
                    BlockCiphers.AES128CTR(),
                    BlockCiphers.AES192CBC(),
                    BlockCiphers.AES192CTR(),
                    BlockCiphers.AES256CBC(),
                    BlockCiphers.AES256CTR(),
                    GcmCiphers.AES128GCM(),
                    GcmCiphers.AES256GCM(),
                    BlockCiphers.BlowfishCBC(),
                    BlockCiphers.BlowfishCTR(),
                    BlockCiphers.Cast128CBC(),
                    BlockCiphers.Cast128CTR(),
                    BlockCiphers.IDEACBC(),
                    BlockCiphers.IDEACTR(),
                    BlockCiphers.Serpent128CBC(),
                    BlockCiphers.Serpent128CTR(),
                    BlockCiphers.Serpent192CBC(),
                    BlockCiphers.Serpent192CTR(),
                    BlockCiphers.Serpent256CBC(),
                    BlockCiphers.Serpent256CTR(),
                    BlockCiphers.TripleDESCBC(),
                    BlockCiphers.TripleDESCTR(),
                    BlockCiphers.Twofish128CBC(),
                    BlockCiphers.Twofish128CTR(),
                    BlockCiphers.Twofish192CBC(),
                    BlockCiphers.Twofish192CTR(),
                    BlockCiphers.Twofish256CBC(),
                    BlockCiphers.Twofish256CTR(),
                    BlockCiphers.TwofishCBC(),
                    StreamCiphers.Arcfour(),
                    StreamCiphers.Arcfour128(),
                    StreamCiphers.Arcfour256()));
        }

        @Override
        public List<Factory.Named<MAC>> getMACFactories() {
            return new ArrayList<>(Arrays.<Factory.Named<MAC>>asList(
                    Macs.HMACSHA1(),
                    Macs.HMACSHA1Etm(),
                    Macs.HMACSHA196(),
                    Macs.HMACSHA196Etm(),
                    Macs.HMACMD5(),
                    Macs.HMACMD5Etm(),
                    Macs.HMACMD596(),
                    Macs.HMACMD596Etm(),
                    Macs.HMACSHA2256(),
                    Macs.HMACSHA2256Etm(),
                    Macs.HMACSHA2512(),
                    Macs.HMACSHA2512Etm(),
                    Macs.HMACRIPEMD160(),
                    Macs.HMACRIPEMD160Etm(),
                    Macs.HMACRIPEMD16096(),
                    Macs.HMACRIPEMD160OpenSsh()));
        }
    },

    /**
     * Modern algorithms that current servers support, close to what the OpenSSH client offers by default. Unlike
     * {@link #LEGACY} it leaves out SHA-1 signatures ({@code ssh-rsa}), DSA, SHA-1 key exchanges, CBC modes and the
     * old ciphers and MACs. It offers the X25519 hybrids and the two RFC 10042 hybrids over NIST curves where the
     * runtime supports them, then Curve25519, ECDH and SHA-2 Diffie-Hellman. It offers ML-DSA and
     * {@code ssh-mldsa44-ed25519} keys where the runtime supports them, then Ed25519, ECDSA and RSA with SHA-2 keys.
     * It uses ChaCha20-Poly1305, AES-GCM, AES-CTR and HMAC-SHA2.
     */
    DEFAULT {
        @Override
        public List<Factory.Named<KeyExchange>> getKeyExchangeFactories() {
            return withOptionalMlKemHybrids(
                    new Curve25519SHA256.Factory(),
                    new Curve25519SHA256.FactoryLibSsh(),
                    new ECDHNistP.Factory256(),
                    new ECDHNistP.Factory384(),
                    new ECDHNistP.Factory521(),
                    new DHGexSHA256.Factory(),
                    DHGroups.Group16SHA512(),
                    DHGroups.Group18SHA512(),
                    DHGroups.Group14SHA256());
        }

        @Override
        public List<Factory.Named<Cipher>> getCipherFactories() {
            return new LinkedList<>(Arrays.<Factory.Named<Cipher>>asList(
                    ChachaPolyCiphers.CHACHA_POLY_OPENSSH(),
                    GcmCiphers.AES128GCM(),
                    GcmCiphers.AES256GCM(),
                    BlockCiphers.AES128CTR(),
                    BlockCiphers.AES192CTR(),
                    BlockCiphers.AES256CTR()));
        }

        @Override
        public List<Factory.Named<MAC>> getMACFactories() {
            return new ArrayList<>(Arrays.<Factory.Named<MAC>>asList(
                    Macs.HMACSHA2256Etm(),
                    Macs.HMACSHA2512Etm(),
                    Macs.HMACSHA2256(),
                    Macs.HMACSHA2512()));
        }
    },

    /**
     * A smaller set for servers that are known to be current: hybrid post-quantum key exchange where the runtime
     * supports it, then Curve25519 and the large SHA-512 Diffie-Hellman groups; only authenticated encryption
     * (ChaCha20-Poly1305, AES-GCM); only encrypt-then-MAC HMAC-SHA2.
     */
    HARDENED {
        @Override
        public List<Factory.Named<KeyExchange>> getKeyExchangeFactories() {
            return withOptionalPostQuantum(
                    new Curve25519SHA256.Factory(),
                    new Curve25519SHA256.FactoryLibSsh(),
                    DHGroups.Group18SHA512(),
                    DHGroups.Group16SHA512());
        }
    },

    /**
     * {@link #HARDENED}, but with only post-quantum algorithms where a classical one could be broken by a future
     * quantum computer: the hybrid key exchanges {@code mlkem768x25519-sha256} and {@code sntrup761x25519-sha512},
     * and the post-quantum host and user key algorithms {@code ssh-mldsa-65}, {@code ssh-mldsa-87},
     * {@code ssh-mldsa-44} and the composite {@code ssh-mldsa44-ed25519}. A connection never falls back to a
     * classical key exchange or host key, so the server needs a host key of one of these types, and public key
     * authentication needs a key of one of them. Each hybrid key exchange is offered when the runtime supports it,
     * and at least one is needed: ML-KEM (Bouncy Castle, or a recent JDK) or sntrup761 (Bouncy Castle). It also needs
     * at least one of these key algorithms (Bouncy Castle, or a recent JDK for all but the composite).
     * {@link #getKeyExchangeFactories()} and {@link #getKeyAlgorithms()}, and so creating a config with this profile,
     * fail when they are missing.
     */
    POST_QUANTUM {
        @Override
        public List<Factory.Named<KeyAlgorithm>> getKeyAlgorithms() {
            final List<Factory.Named<KeyAlgorithm>> algorithms = postQuantumKeyAlgorithms();
            if (algorithms.isEmpty()) {
                throw new IllegalStateException("The POST_QUANTUM security profile needs the ssh-mldsa-* or "
                        + "ssh-mldsa44-ed25519 key algorithms, which this runtime does not support: it requires a "
                        + "JCA provider for ML-DSA, such as Bouncy Castle or the JDK's own");
            }
            return algorithms;
        }

        @Override
        public List<Factory.Named<KeyExchange>> getKeyExchangeFactories() {
            if (!MLKEM768X25519SHA256.isSupported() && !SNTRUP761X25519SHA512.isSupported()) {
                throw new IllegalStateException("The POST_QUANTUM security profile needs the mlkem768x25519-sha256 "
                        + "or the sntrup761x25519-sha512 key exchange, which this runtime does not support: "
                        + "mlkem768x25519-sha256 requires a JCA provider for ML-KEM-768 plus either Java 21+ "
                        + "(javax.crypto.KEM) or Bouncy Castle PQC on the classpath, and sntrup761x25519-sha512 "
                        + "requires Bouncy Castle on the classpath");
            }
            return withOptionalPostQuantum();
        }
    };

    /**
     * The key exchanges of this profile, most preferred first, ending with the {@code ext-info-c} marker (RFC 8308).
     *
     * @throws IllegalStateException for {@link #POST_QUANTUM} when the runtime supports neither ML-KEM nor sntrup761
     */
    public abstract List<Factory.Named<KeyExchange>> getKeyExchangeFactories();

    /**
     * The host and user key algorithms of this profile, most preferred first.
     *
     * @throws IllegalStateException for {@link #POST_QUANTUM} when the runtime supports no post-quantum key algorithm
     */
    public List<Factory.Named<KeyAlgorithm>> getKeyAlgorithms() {
        return modernKeyAlgorithms();
    }

    /**
     * The ciphers of this profile, most preferred first, including ones the runtime may not be able to provide;
     * {@link #init(ConfigImpl)} and {@link DefaultConfig} leave those out.
     */
    public List<Factory.Named<Cipher>> getCipherFactories() {
        return new LinkedList<>(Arrays.<Factory.Named<Cipher>>asList(
                ChachaPolyCiphers.CHACHA_POLY_OPENSSH(),
                GcmCiphers.AES256GCM(),
                GcmCiphers.AES128GCM()));
    }

    /** The MACs of this profile, most preferred first. */
    public List<Factory.Named<MAC>> getMACFactories() {
        return new ArrayList<>(Arrays.<Factory.Named<MAC>>asList(
                Macs.HMACSHA2512Etm(),
                Macs.HMACSHA2256Etm()));
    }

    /**
     * Sets the key exchanges, key algorithms, ciphers and MACs of {@code config} to those of this profile, leaving
     * out ciphers the runtime cannot provide. Everything else in the config is left as it is.
     *
     * @throws IllegalStateException for {@link #POST_QUANTUM} when the runtime supports neither ML-KEM nor sntrup761,
     *                               or supports no post-quantum key algorithm; {@code config} is then left as it was
     */
    public void init(ConfigImpl config) {
        // Both are asked for before anything is set, because POST_QUANTUM can refuse either of them.
        final List<Factory.Named<KeyExchange>> keyExchanges = getKeyExchangeFactories();
        final List<Factory.Named<KeyAlgorithm>> keyAlgorithms = getKeyAlgorithms();
        config.setKeyExchangeFactories(keyExchanges);
        config.setKeyAlgorithms(keyAlgorithms);
        config.setCipherFactories(availableCiphers(getCipherFactories(), config.getLoggerFactory().getLogger(getClass())));
        config.setMACFactories(getMACFactories());
    }

    /** Returns {@code ciphers} without the ones that cannot be initialised on this runtime. */
    static List<Factory.Named<Cipher>> availableCiphers(List<Factory.Named<Cipher>> ciphers, Logger log) {
        final List<Factory.Named<Cipher>> available = new LinkedList<>(ciphers);
        final ListIterator<Factory.Named<Cipher>> factories = available.listIterator();
        while (factories.hasNext()) {
            final Factory.Named<Cipher> factory = factories.next();
            try {
                final Cipher cipher = factory.create();
                final byte[] key = new byte[cipher.getBlockSize()];
                final byte[] iv = new byte[cipher.getIVSize()];
                cipher.init(Cipher.Mode.Encrypt, key, iv);
            } catch (Exception e) {
                log.info("Cipher [{}] disabled: {}", factory.getName(), Optional.ofNullable(e.getCause()).map(Throwable::getMessage), e);
                factories.remove();
            }
        }
        return available;
    }

    /**
     * The hybrid post-quantum key exchanges the runtime supports, in the order OpenSSH prefers them
     * ({@code mlkem768x25519-sha256}, then {@code sntrup761x25519-sha512} under both its names), then
     * {@code classical}, then the {@code ext-info-c} marker that asks the server for SSH_MSG_EXT_INFO (RFC 8308).
     */
    @SafeVarargs
    private static List<Factory.Named<KeyExchange>> withOptionalPostQuantum(Factory.Named<KeyExchange>... classical) {
        return keyExchanges(false, classical);
    }

    /**
     * The X25519 hybrids followed by the RFC 10042 ML-KEM hybrids over NIST curves, then the
     * classical methods and {@code ext-info-c}.
     */
    @SafeVarargs
    private static List<Factory.Named<KeyExchange>> withOptionalMlKemHybrids(Factory.Named<KeyExchange>... classical) {
        return keyExchanges(true, classical);
    }

    private static List<Factory.Named<KeyExchange>> keyExchanges(boolean includeNistHybrids,
                                                                 Factory.Named<KeyExchange>[] classical) {
        final List<Factory.Named<KeyExchange>> factories = new ArrayList<>();
        if (MLKEM768X25519SHA256.isSupported()) {
            factories.add(new MLKEM768X25519SHA256.Factory());
        }
        if (SNTRUP761X25519SHA512.isSupported()) {
            factories.add(new SNTRUP761X25519SHA512.Factory());
            factories.add(new SNTRUP761X25519SHA512.FactoryOpenSsh());
        }
        if (includeNistHybrids && MLKEMNistPHybrid.isSupported256()) {
            factories.add(new MLKEMNistPHybrid.Factory256());
        }
        if (includeNistHybrids && MLKEMNistPHybrid.isSupported384()) {
            factories.add(new MLKEMNistPHybrid.Factory384());
        }
        factories.addAll(Arrays.asList(classical));
        factories.add(new ExtInfoClientFactory());
        return factories;
    }

    /**
     * The post-quantum key algorithms the runtime supports: ML-DSA, the draft's recommended {@code ssh-mldsa-65}
     * first, then the composite {@code ssh-mldsa44-ed25519}.
     */
    private static List<Factory.Named<KeyAlgorithm>> postQuantumKeyAlgorithms() {
        final List<Factory.Named<KeyAlgorithm>> algorithms = new ArrayList<>();
        if (SignatureMLDSA.ParameterSet.MLDSA65.isSupported()) {
            algorithms.add(KeyAlgorithms.MLDSA65());
        }
        if (SignatureMLDSA.ParameterSet.MLDSA87.isSupported()) {
            algorithms.add(KeyAlgorithms.MLDSA87());
        }
        if (SignatureMLDSA.ParameterSet.MLDSA44.isSupported()) {
            algorithms.add(KeyAlgorithms.MLDSA44());
        }
        if (MLDSA44Ed25519.isSupported()) {
            algorithms.add(KeyAlgorithms.MLDSA44Ed25519());
        }
        return algorithms;
    }

    /** The post-quantum key algorithms the runtime supports, then the classical ones that current servers support. */
    private static List<Factory.Named<KeyAlgorithm>> modernKeyAlgorithms() {
        final List<Factory.Named<KeyAlgorithm>> algorithms = postQuantumKeyAlgorithms();
        algorithms.addAll(Arrays.<Factory.Named<KeyAlgorithm>>asList(
                KeyAlgorithms.EdDSA25519CertV01(),
                KeyAlgorithms.EdDSA25519(),
                KeyAlgorithms.SkSSHEd25519(),
                KeyAlgorithms.SkECDSANistp256(),
                KeyAlgorithms.ECDSASHANistp521CertV01(),
                KeyAlgorithms.ECDSASHANistp521(),
                KeyAlgorithms.ECDSASHANistp384CertV01(),
                KeyAlgorithms.ECDSASHANistp384(),
                KeyAlgorithms.ECDSASHANistp256CertV01(),
                KeyAlgorithms.ECDSASHANistp256(),
                KeyAlgorithms.RSASHA512(),
                KeyAlgorithms.RSASHA256(),
                KeyAlgorithms.RSASHA512CertV01(),
                KeyAlgorithms.RSASHA256CertV01()));
        return algorithms;
    }
}
