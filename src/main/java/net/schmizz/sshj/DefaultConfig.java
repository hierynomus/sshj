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

import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyV1KeyFile;
import net.schmizz.keepalive.KeepAliveProvider;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.LoggerFactory;
import net.schmizz.sshj.transport.cipher.Cipher;
import net.schmizz.sshj.transport.compression.NoneCompression;
import net.schmizz.sshj.transport.random.JCERandom;
import net.schmizz.sshj.transport.random.SingletonRandomFactory;
import net.schmizz.sshj.userauth.keyprovider.OpenSSHKeyFile;
import net.schmizz.sshj.userauth.keyprovider.PKCS8KeyFile;
import net.schmizz.sshj.userauth.keyprovider.PuTTYKeyFile;
import org.slf4j.Logger;

import java.util.List;
import java.util.Objects;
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
     * @throws IllegalStateException for {@link SecurityProfile#POST_QUANTUM} when the runtime supports neither ML-KEM
     *                               nor sntrup761, or supports no post-quantum key algorithm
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
        setKeyExchangeFactories(securityProfile.getKeyExchangeFactories());
    }

    protected void initKeyAlgorithms() {
        setKeyAlgorithms(securityProfile.getKeyAlgorithms());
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
        return securityProfile.getCipherFactories();
    }

    protected void initCipherFactories() {
        final List<Factory.Named<Cipher>> available = SecurityProfile.availableCiphers(getDefaultCipherFactories(), log);
        setCipherFactories(available);
        log.debug("Available Ciphers {}", available);
    }

    protected void initMACFactories() {
        setMACFactories(securityProfile.getMACFactories());
    }

    protected void initCompressionFactories() {
        setCompressionFactories(new NoneCompression.Factory());
    }
}
