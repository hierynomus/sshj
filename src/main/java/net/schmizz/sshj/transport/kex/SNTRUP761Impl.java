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

import net.schmizz.sshj.common.SshjKEM;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMExtractor;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePrivateKeyParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePublicKeyParameters;

import java.security.SecureRandom;
import java.util.Objects;

/**
 * sntrup761 backed by Bouncy Castle's lightweight NTRU Prime API. No JCA provider offers sntrup761 under the
 * {@code BC} provider, and the JDK has none, so this does not go through {@link net.schmizz.sshj.common.SecurityUtils}.
 *
 * <p>This is the only class that refers to Bouncy Castle types. It must only be loaded through {@link SNTRUP761},
 * after {@link #probe()} has succeeded, so that a missing or incompatible Bouncy Castle surfaces as a
 * {@link LinkageError} there rather than at an arbitrary call site.</p>
 */
final class SNTRUP761Impl {

    /** Shared {@link SecureRandom}, which is thread-safe, to pay the seed cost only once. */
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final SNTRUPrimeParameters PARAMETERS = SNTRUPrimeParameters.sntrup761;

    private SNTRUPrimePrivateKeyParameters privateKey;

    /**
     * Touches every Bouncy Castle class this implementation needs, so that an absent or incompatible Bouncy Castle
     * fails here with a {@link LinkageError} (for example {@link NoClassDefFoundError}), and checks that its sizes
     * are those of sntrup761.
     */
    static void probe() {
        Objects.requireNonNull(SNTRUPrimeKeyPairGenerator.class);
        Objects.requireNonNull(SNTRUPrimeKeyGenerationParameters.class);
        Objects.requireNonNull(SNTRUPrimeKEMExtractor.class);
        Objects.requireNonNull(SNTRUPrimeKEMGenerator.class);
        Objects.requireNonNull(SNTRUPrimePublicKeyParameters.class);
        Objects.requireNonNull(AsymmetricCipherKeyPair.class);
        Objects.requireNonNull(SecretWithEncapsulation.class);
        if (PARAMETERS.getPublicKeyBytes() != SNTRUP761.PUBLIC_KEY_LENGTH
                || PARAMETERS.getSessionKeySize() / 8 != SNTRUP761.SHARED_SECRET_LENGTH) {
            throw new IllegalStateException("Unexpected Bouncy Castle sntrup761 parameters");
        }
    }

    /** Generates the ephemeral key pair and returns the raw public key. */
    byte[] generateKeyPair() {
        final SNTRUPrimeKeyPairGenerator generator = new SNTRUPrimeKeyPairGenerator();
        generator.init(new SNTRUPrimeKeyGenerationParameters(SECURE_RANDOM, PARAMETERS));
        final AsymmetricCipherKeyPair keyPair = generator.generateKeyPair();
        privateKey = (SNTRUPrimePrivateKeyParameters) keyPair.getPrivate();
        return ((SNTRUPrimePublicKeyParameters) keyPair.getPublic()).getEncoded();
    }

    byte[] decapsulate(byte[] ciphertext) {
        return new SNTRUPrimeKEMExtractor(privateKey).extractSecret(ciphertext);
    }

    static SshjKEM.Encapsulated encapsulate(byte[] peerPublicKey) {
        final SecretWithEncapsulation result = new SNTRUPrimeKEMGenerator(SECURE_RANDOM)
                .generateEncapsulated(new SNTRUPrimePublicKeyParameters(PARAMETERS, peerPublicKey));
        try {
            return new SshjKEM.Encapsulated(result.getEncapsulation(), result.getSecret());
        } finally {
            try {
                result.destroy();
            } catch (Exception ignore) {
                // best-effort wipe
            }
        }
    }
}
