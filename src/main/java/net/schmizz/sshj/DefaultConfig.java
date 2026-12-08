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
import com.hierynomus.sshj.transport.cipher.BlockCiphers;
import com.hierynomus.sshj.transport.cipher.ChachaPolyCiphers;
import com.hierynomus.sshj.transport.cipher.GcmCiphers;
import com.hierynomus.sshj.transport.cipher.StreamCiphers;
import com.hierynomus.sshj.transport.kex.DHGroups;
import com.hierynomus.sshj.transport.kex.ExtInfoClientFactory;
import com.hierynomus.sshj.transport.kex.ExtendedDHGroups;
import com.hierynomus.sshj.transport.mac.Macs;
import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyV1KeyFile;
import net.schmizz.keepalive.KeepAliveProvider;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.LoggerFactory;
import net.schmizz.sshj.transport.cipher.Cipher;
import net.schmizz.sshj.transport.compression.NoneCompression;
import net.schmizz.sshj.transport.kex.Curve25519SHA256;
import net.schmizz.sshj.transport.kex.DHGexSHA1;
import net.schmizz.sshj.transport.kex.DHGexSHA256;
import net.schmizz.sshj.transport.kex.ECDHNistP;
import net.schmizz.sshj.transport.kex.KeyExchange;
import net.schmizz.sshj.transport.kex.MLKEM768X25519SHA256;
import net.schmizz.sshj.transport.mac.MAC;
import net.schmizz.sshj.transport.random.JCERandom;
import net.schmizz.sshj.transport.random.SingletonRandomFactory;
import net.schmizz.sshj.userauth.keyprovider.OpenSSHKeyFile;
import net.schmizz.sshj.userauth.keyprovider.PKCS8KeyFile;
import net.schmizz.sshj.userauth.keyprovider.PuTTYKeyFile;
import org.slf4j.Logger;

import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedList;
import java.util.ListIterator;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;

/**
 * A {@link Config} with the algorithms of a {@link SecurityProfile}, plus the key file formats, random source and
 * keep-alive that sshj uses by default.
 * <p>
 * {@code new DefaultConfig()} uses {@link SecurityProfile#DEFAULT}; pass a profile to pick another, for example
 * {@code new DefaultConfig(SecurityProfile.LEGACY)} to talk to an old server. Subclasses can still override the
 * {@code init...} methods, and {@link #getSecurityProfile()} tells them which profile was asked for.
 */
public class DefaultConfig
        extends ConfigImpl {

    private Logger log;

    private final SecurityProfile securityProfile;

    /** A config with the {@link SecurityProfile#DEFAULT} algorithms. */
    public DefaultConfig() {
        this(SecurityProfile.DEFAULT);
    }

    /**
     * A config with the algorithms of {@code securityProfile}.
     *
     * @throws IllegalStateException for {@link SecurityProfile#POST_QUANTUM} when the runtime has no ML-KEM support
     */
    public DefaultConfig(SecurityProfile securityProfile) {
        this.securityProfile = Objects.requireNonNull(securityProfile, "securityProfile");
        setLoggerFactory(LoggerFactory.DEFAULT);
        setVersion(readVersionFromProperties());
        initKeyExchangeFactories();
        initKeyAlgorithms();
        initRandomFactory();
        initFileKeyProviderFactories();
        initCipherFactories();
        initCompressionFactories();
        initMACFactories();
        setKeepAliveProvider(KeepAliveProvider.HEARTBEAT);
    }

    /** The profile this config was created with. */
    public SecurityProfile getSecurityProfile() {
        return securityProfile;
    }

    private String readVersionFromProperties() {
        try {
            Properties properties = new Properties();
            properties.load(DefaultConfig.class.getClassLoader().getResourceAsStream("sshj.properties"));
            String property = properties.getProperty("sshj.version");
            return "SSHJ_" + property.replace('-', '_'); // '-' is a disallowed character, see RFC-4253#section-4.2
        } catch (Exception e) {
            log.error("Could not read the sshj.properties file, returning an 'unknown' version as fallback.");
            return "SSHJ_VERSION_UNKNOWN";
        }
    }

    @Override
    public void setLoggerFactory(LoggerFactory loggerFactory) {
        super.setLoggerFactory(loggerFactory);
        log = loggerFactory.getLogger(getClass());
    }

    protected void initKeyExchangeFactories() {
        final List<Factory.Named<KeyExchange>> factories = new ArrayList<>();
        if (MLKEM768X25519SHA256.isSupported()) {
            factories.add(new MLKEM768X25519SHA256.Factory());
        } else if (securityProfile == SecurityProfile.POST_QUANTUM) {
            throw new IllegalStateException("The POST_QUANTUM security profile needs the mlkem768x25519-sha256 key "
                    + "exchange, which this runtime does not support: it requires a JCA provider for ML-KEM-768 plus "
                    + "either Java 21+ (javax.crypto.KEM) or Bouncy Castle PQC on the classpath");
        }
        switch (securityProfile) {
            case LEGACY:
                factories.addAll(legacyKeyExchanges());
                break;
            case DEFAULT:
                factories.addAll(Arrays.<Factory.Named<KeyExchange>>asList(
                        new Curve25519SHA256.Factory(),
                        new Curve25519SHA256.FactoryLibSsh(),
                        new ECDHNistP.Factory256(),
                        new ECDHNistP.Factory384(),
                        new ECDHNistP.Factory521(),
                        new DHGexSHA256.Factory(),
                        DHGroups.Group16SHA512(),
                        DHGroups.Group18SHA512(),
                        DHGroups.Group14SHA256()));
                break;
            case HARDENED:
                factories.addAll(Arrays.<Factory.Named<KeyExchange>>asList(
                        new Curve25519SHA256.Factory(),
                        new Curve25519SHA256.FactoryLibSsh(),
                        DHGroups.Group18SHA512(),
                        DHGroups.Group16SHA512()));
                break;
            case POST_QUANTUM:
                break;
        }
        // Not a key exchange: tells the server the client wants SSH_MSG_EXT_INFO (RFC 8308).
        factories.add(new ExtInfoClientFactory());
        setKeyExchangeFactories(factories);
    }

    private static List<Factory.Named<KeyExchange>> legacyKeyExchanges() {
        return Arrays.<Factory.Named<KeyExchange>>asList(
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

    protected void initKeyAlgorithms() {
        switch (securityProfile) {
            case LEGACY:
                setKeyAlgorithms(legacyKeyAlgorithms());
                break;
            default:
                setKeyAlgorithms(modernKeyAlgorithms());
                break;
        }
    }

    private static List<Factory.Named<KeyAlgorithm>> modernKeyAlgorithms() {
        return Arrays.<Factory.Named<KeyAlgorithm>>asList(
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
                KeyAlgorithms.RSASHA256CertV01());
    }

    private static List<Factory.Named<KeyAlgorithm>> legacyKeyAlgorithms() {
        return Arrays.<Factory.Named<KeyAlgorithm>>asList(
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
                KeyAlgorithms.RSASHA256CertV01(),
                KeyAlgorithms.SSHRSACertV01(),
                KeyAlgorithms.SSHDSSCertV01(),
                KeyAlgorithms.SSHRSA(),
                KeyAlgorithms.SSHDSA());
    }

    protected void initRandomFactory() {
        setRandomFactory(new SingletonRandomFactory(new JCERandom.Factory()));
    }

    protected void initFileKeyProviderFactories() {
        setFileKeyProviderFactories(
                new OpenSSHKeyV1KeyFile.Factory(),
                new PKCS8KeyFile.Factory(),
                new OpenSSHKeyFile.Factory(),
                new PuTTYKeyFile.Factory()
        );
    }

    /** The ciphers of the security profile, before the ones the runtime cannot provide are dropped. */
    protected List<Factory.Named<Cipher>> getDefaultCipherFactories() {
        switch (securityProfile) {
            case LEGACY:
                return legacyCiphers();
            case DEFAULT:
                return new LinkedList<>(Arrays.<Factory.Named<Cipher>>asList(
                        ChachaPolyCiphers.CHACHA_POLY_OPENSSH(),
                        GcmCiphers.AES128GCM(),
                        GcmCiphers.AES256GCM(),
                        BlockCiphers.AES128CTR(),
                        BlockCiphers.AES192CTR(),
                        BlockCiphers.AES256CTR()));
            default:
                return new LinkedList<>(Arrays.<Factory.Named<Cipher>>asList(
                        ChachaPolyCiphers.CHACHA_POLY_OPENSSH(),
                        GcmCiphers.AES256GCM(),
                        GcmCiphers.AES128GCM()));
        }
    }

    private static List<Factory.Named<Cipher>> legacyCiphers() {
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
                StreamCiphers.Arcfour256())
        );
    }

    protected void initCipherFactories() {
        List<Factory.Named<Cipher>> avail = getDefaultCipherFactories();

        final ListIterator<Factory.Named<Cipher>> factories = avail.listIterator();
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

        setCipherFactories(avail);
        log.debug("Available Ciphers {}", avail);
    }

    protected void initMACFactories() {
        switch (securityProfile) {
            case LEGACY:
                setMACFactories(legacyMacs());
                break;
            case DEFAULT:
                setMACFactories(Macs.HMACSHA2256Etm(), Macs.HMACSHA2512Etm(), Macs.HMACSHA2256(), Macs.HMACSHA2512());
                break;
            default:
                setMACFactories(Macs.HMACSHA2512Etm(), Macs.HMACSHA2256Etm());
                break;
        }
    }

    private static List<Factory.Named<MAC>> legacyMacs() {
        return Arrays.<Factory.Named<MAC>>asList(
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
                Macs.HMACRIPEMD160OpenSsh());
    }

    protected void initCompressionFactories() {
        setCompressionFactories(new NoneCompression.Factory());
    }
}
