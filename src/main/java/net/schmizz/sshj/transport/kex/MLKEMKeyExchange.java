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

import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.transport.TransportException;
import net.schmizz.sshj.transport.digest.Digest;
import net.schmizz.sshj.transport.digest.SHA256;
import net.schmizz.sshj.transport.digest.SHA384;

import java.security.GeneralSecurityException;

/**
 * Experimental standalone ML-KEM key exchange from
 * <a href="https://datatracker.ietf.org/doc/html/draft-harrison-sshm-mlkem-03">draft-harrison-sshm-mlkem-03</a>.
 * Revision -03 specifies an SSH string for the raw shared secret. Earlier revisions also
 * described an {@code mpint} encoding under the same algorithm names. Peers must use
 * the SSH string encoding.
 * <p>
 * To opt in, check {@code isSupported()} on a named factory before adding it to the
 * client configuration.
 */
public final class MLKEMKeyExchange extends KEMKeyExchangeBase {

    private MLKEMKeyExchange(String name, Digest digest, MLKEM.ParameterSet parameterSet) {
        super(name, digest, new MLKEM(parameterSet));
    }

    @Override
    byte[] createClientMessage() throws GeneralSecurityException {
        return generateKemPublicKey();
    }

    @Override
    byte[] computeSharedSecret(byte[] ciphertext) throws TransportException {
        if (ciphertext.length != ciphertextLength()) {
            throw new TransportException(DisconnectReason.KEY_EXCHANGE_FAILED,
                    "Invalid " + name + " ciphertext length: " + ciphertext.length);
        }
        return decapsulate(ciphertext);
    }

    /** Named factory for {@code mlkem512-sha256}. */
    public static final class Factory512 extends MLKEMFactory {
        public Factory512() {
            super("mlkem512-sha256", MLKEM.ParameterSet.MLKEM512, "SHA-256", SHA256::new);
        }
    }

    /** Named factory for {@code mlkem768-sha256}. */
    public static final class Factory768 extends MLKEMFactory {
        public Factory768() {
            super("mlkem768-sha256", MLKEM.ParameterSet.MLKEM768, "SHA-256", SHA256::new);
        }
    }

    /** Named factory for {@code mlkem1024-sha384}. */
    public static final class Factory1024 extends MLKEMFactory {
        public Factory1024() {
            super("mlkem1024-sha384", MLKEM.ParameterSet.MLKEM1024, "SHA-384", SHA384::new);
        }
    }

    private abstract static class MLKEMFactory implements Factory.Named<KeyExchange> {
        private final String name;
        private final MLKEM.ParameterSet parameterSet;
        private final String digestAlgorithm;
        private final Factory<Digest> digestFactory;

        MLKEMFactory(String name, MLKEM.ParameterSet parameterSet, String digestAlgorithm, Factory<Digest> digestFactory) {
            this.name = name;
            this.parameterSet = parameterSet;
            this.digestAlgorithm = digestAlgorithm;
            this.digestFactory = digestFactory;
        }

        @Override
        public String getName() {
            return name;
        }

        /**
         * @return {@code true} if the configured providers offer the required key generation,
         *         key factory, KEM, and hash services
         */
        public boolean isSupported() {
            return parameterSet.isSupported()
                    && SecurityUtils.isAlgorithmAvailable("MessageDigest", digestAlgorithm);
        }

        @Override
        public KeyExchange create() {
            if (!isSupported()) {
                throw new IllegalStateException(name + " is not supported on this runtime");
            }
            return new MLKEMKeyExchange(name, digestFactory.create(), parameterSet);
        }
    }
}
