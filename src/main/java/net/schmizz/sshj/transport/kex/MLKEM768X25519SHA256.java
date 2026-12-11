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

import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.transport.digest.SHA256;

/** The RFC 10042 ML-KEM-768 and X25519 hybrid key exchange. */
public class MLKEM768X25519SHA256 extends HybridX25519KeyExchange {

    private static final String NAME = "mlkem768x25519-sha256";

    /** Returns whether the configured providers supply the required services. */
    public static boolean isSupported() {
        return Curve25519DH.isSupported()
                && SecurityUtils.isAlgorithmAvailable("KeyPairGenerator", MLKEM768.KEY_ALGORITHM)
                && SecurityUtils.isAlgorithmAvailable("KeyFactory", MLKEM768.KEY_ALGORITHM)
                && SecurityUtils.isAlgorithmAvailable("KEM", MLKEM768.KEM_ALGORITHM)
                && SecurityUtils.isAlgorithmAvailable("MessageDigest", "SHA-256");
    }

    /** Named factory for the {@code mlkem768x25519-sha256} key exchange. */
    public static class Factory implements net.schmizz.sshj.common.Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            if (!isSupported()) {
                throw new IllegalStateException(NAME + " is not supported on this runtime");
            }
            return new MLKEM768X25519SHA256();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

    public MLKEM768X25519SHA256() {
        super(NAME, new SHA256(), new MLKEM768());
    }
}
