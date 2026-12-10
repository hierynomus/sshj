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

/**
 * Post-Quantum Traditional (PQ/T) hybrid SSH key exchange combining
 * {@code curve25519-sha256} with {@code ML-KEM-768}, as defined in the IETF
 * draft <em>draft-kampanakis-curdle-ssh-pq-ke</em> and implemented by
 * OpenSSH&nbsp;9.9+ under the algorithm name {@code mlkem768x25519-sha256}.
 *
 * <p>The wire protocol is that of {@link AbstractHybridX25519}, where {@code C_PK2} / {@code S_CT2} are the
 * ML-KEM-768 client public key ({@value MLKEM768#PUBLIC_KEY_LENGTH} bytes) and server ciphertext
 * ({@value MLKEM768#CIPHERTEXT_LENGTH} bytes) respectively, and {@code K = SHA-256(K_PQ || K_CL)}.</p>
 */
public class MLKEM768X25519SHA256 extends AbstractHybridX25519 {

    private static final String NAME = "mlkem768x25519-sha256";

    /**
     * Whether this hybrid key exchange can be used at runtime. Requires a JCA provider
     * that supplies an {@code ML-KEM-768} {@link java.security.KeyPairGenerator} and
     * {@link java.security.KeyFactory}, plus one of:
     * <ul>
     *   <li>the JDK&nbsp;21+ {@code javax.crypto.KEM} API together with a provider that
     *       registers an {@code ML-KEM} KEM service, or</li>
     *   <li>the Bouncy Castle PQC lightweight API
     *       ({@code org.bouncycastle.pqc.crypto.mlkem}) on the classpath, which works
     *       on any JDK.</li>
     * </ul>
     * When neither is reachable callers should refrain from advertising the algorithm.
     *
     * @return {@code true} iff a working ML-KEM-768 implementation is reachable
     */
    public static boolean isSupported() {
        return SecurityUtils.isAlgorithmAvailable("KeyPairGenerator", MLKEM768.KEY_ALGORITHM)
                && SecurityUtils.isAlgorithmAvailable("KeyFactory", MLKEM768.KEY_ALGORITHM)
                && SecurityUtils.isAlgorithmAvailable("KEM", MLKEM768.KEM_ALGORITHM);
    }

    /** Named factory for the {@code mlkem768x25519-sha256} key exchange. */
    public static class Factory implements net.schmizz.sshj.common.Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            if (!isSupported()) {
                throw new IllegalStateException(
                        "mlkem768x25519-sha256 is not supported on this runtime: requires a JCA "
                                + "provider for ML-KEM-768 plus either Java 21+ (javax.crypto.KEM) "
                                + "or Bouncy Castle PQC on the classpath");
            }
            return new MLKEM768X25519SHA256();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

    public MLKEM768X25519SHA256() {
        super(new SHA256(), new MLKEM768());
    }
}
