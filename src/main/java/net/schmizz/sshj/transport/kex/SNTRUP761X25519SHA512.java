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
import net.schmizz.sshj.transport.digest.SHA512;

/**
 * Post-Quantum Traditional (PQ/T) hybrid SSH key exchange combining X25519 with the Streamlined NTRU Prime KEM
 * sntrup761, as defined in RFC&nbsp;9941 under the name {@code sntrup761x25519-sha512} and implemented by
 * OpenSSH&nbsp;8.5+ under {@code sntrup761x25519-sha512@openssh.com}. Both names denote the same key exchange.
 *
 * <p>The wire protocol is that of {@link HybridX25519KeyExchange}, where {@code C_PK2} / {@code S_CT2} are the
 * sntrup761 client public key ({@value SNTRUP761#PUBLIC_KEY_LENGTH} bytes) and server ciphertext
 * ({@value SNTRUP761#CIPHERTEXT_LENGTH} bytes) respectively, and {@code K = SHA-512(K_PQ || K_CL)}.</p>
 */
public class SNTRUP761X25519SHA512 extends HybridX25519KeyExchange {

    /**
     * Whether this hybrid key exchange can be used at runtime. sntrup761 is only implemented by Bouncy Castle, so
     * this requires Bouncy Castle on the classpath, on any JDK.
     *
     * @return whether sntrup761, X25519, and SHA-512 are available
     */
    public static boolean isSupported() {
        return SNTRUP761.isAvailable()
                && Curve25519DH.isSupported()
                && SecurityUtils.isAlgorithmAvailable("MessageDigest", "SHA-512");
    }

    /** Named factory for the {@code sntrup761x25519-sha512} key exchange (RFC 9941). */
    public static class Factory implements net.schmizz.sshj.common.Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            return SNTRUP761X25519SHA512.create(getName());
        }

        @Override
        public String getName() {
            return "sntrup761x25519-sha512";
        }
    }

    /** Named factory for {@code sntrup761x25519-sha512@openssh.com}, the name OpenSSH 8.5 to 9.8 know it by. */
    public static class FactoryOpenSsh implements net.schmizz.sshj.common.Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            return SNTRUP761X25519SHA512.create(getName());
        }

        @Override
        public String getName() {
            return "sntrup761x25519-sha512@openssh.com";
        }
    }

    private static KeyExchange create(String name) {
        if (!isSupported()) {
            throw new IllegalStateException(name + " is not supported on this runtime: requires sntrup761, X25519 and SHA-512");
        }
        return new SNTRUP761X25519SHA512(name);
    }

    public SNTRUP761X25519SHA512() {
        this("sntrup761x25519-sha512");
    }

    private SNTRUP761X25519SHA512(String name) {
        super(name, new SHA512(), new SNTRUP761());
    }
}
