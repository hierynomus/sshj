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

/**
 * Picks the algorithms a {@link DefaultConfig} offers, so that choosing between compatibility and strength is one
 * decision rather than a list of algorithm names. Pass one to {@link DefaultConfig#DefaultConfig(SecurityProfile)};
 * {@link DefaultConfig#DefaultConfig()} uses {@link #DEFAULT}. Anything a profile picks can still be changed with the
 * setters of {@link ConfigImpl}.
 */
public enum SecurityProfile {

    /**
     * Everything sshj supports, including algorithms that are broken or deprecated, such as SHA-1 signatures
     * ({@code ssh-rsa}), DSA, {@code diffie-hellman-group1-sha1}, CBC modes, RC4 and MD5. Use it only to talk to old
     * servers or devices that support nothing better.
     */
    LEGACY,

    /**
     * Modern algorithms that current servers support, close to what the OpenSSH client offers by default. Unlike
     * {@link #LEGACY} it leaves out SHA-1 signatures ({@code ssh-rsa}), DSA, SHA-1 key exchanges, CBC modes and the
     * old ciphers and MACs. It offers hybrid
     * post-quantum key exchange where the runtime supports it, then Curve25519, ECDH and SHA-2 Diffie-Hellman;
     * Ed25519, ECDSA and RSA with SHA-2 keys; ChaCha20-Poly1305, AES-GCM and AES-CTR; HMAC-SHA2.
     */
    DEFAULT,

    /**
     * A smaller set for servers that are known to be current: hybrid post-quantum key exchange where the runtime
     * supports it, then Curve25519 and the large SHA-512 Diffie-Hellman groups; only authenticated encryption
     * (ChaCha20-Poly1305, AES-GCM); only encrypt-then-MAC HMAC-SHA2.
     */
    HARDENED,

    /**
     * {@link #HARDENED}, but with only the hybrid post-quantum key exchange {@code mlkem768x25519-sha256}, so a
     * connection never falls back to a key exchange that a future quantum computer could break. Only the key
     * exchange is post-quantum: host and user keys are not. Needs ML-KEM support in the runtime (Java 21+ with an
     * ML-KEM provider, or Bouncy Castle); {@link DefaultConfig#DefaultConfig(SecurityProfile)} fails when it is
     * missing.
     */
    POST_QUANTUM
}
