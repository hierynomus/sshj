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

import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.transport.digest.Digest;
import net.schmizz.sshj.transport.digest.SHA256;
import net.schmizz.sshj.transport.digest.SHA384;

import java.security.GeneralSecurityException;
import java.security.spec.ECGenParameterSpec;

/** The RFC 10042 ML-KEM hybrids using the NIST P-256 and P-384 curves. */
public final class MLKEMNistPHybrid extends HybridKeyExchange<ECDH> {

    private enum Variant {
        P256("mlkem768nistp256-sha256", MLKEM.ParameterSet.MLKEM768, "secp256r1", 65, "SHA-256", SHA256::new),
        P384("mlkem1024nistp384-sha384", MLKEM.ParameterSet.MLKEM1024, "secp384r1", 97, "SHA-384", SHA384::new);

        private final String name;
        private final MLKEM.ParameterSet parameterSet;
        private final String curve;
        private final int publicKeyLength;
        private final String digestAlgorithm;
        private final Factory<Digest> digestFactory;

        Variant(String name, MLKEM.ParameterSet parameterSet, String curve, int publicKeyLength,
                String digestAlgorithm, Factory<Digest> digestFactory) {
            this.name = name;
            this.parameterSet = parameterSet;
            this.curve = curve;
            this.publicKeyLength = publicKeyLength;
            this.digestAlgorithm = digestAlgorithm;
            this.digestFactory = digestFactory;
        }

        boolean isSupported() {
            return parameterSet.isSupported() && ECDH.isSupported(curve)
                    && SecurityUtils.isAlgorithmAvailable("MessageDigest", digestAlgorithm);
        }

        KeyExchange create() {
            if (!isSupported()) {
                throw new IllegalStateException(name + " is not supported on this runtime");
            }
            return new MLKEMNistPHybrid(this);
        }
    }

    private MLKEMNistPHybrid(Variant variant) {
        super(variant.name, variant.digestFactory.create(), new MLKEM(variant.parameterSet), new ECDH(),
                new ECGenParameterSpec(variant.curve), variant.publicKeyLength);
    }

    @Override
    boolean acceptsClassicalPublicKeyLength(int length) {
        // A compressed SEC 1 point keeps the prefix byte and just the x coordinate.
        return super.acceptsClassicalPublicKeyLength(length) || length == (classicalPublicKeyLength + 1) / 2;
    }

    @Override
    byte[] computeClassicalSecret(byte[] publicKey) throws GeneralSecurityException {
        return classicalAgreement.computeSharedSecret(publicKey);
    }

    /** Returns whether the runtime supports {@code mlkem768nistp256-sha256}. */
    public static boolean isSupported256() {
        return Variant.P256.isSupported();
    }

    /** Returns whether the runtime supports {@code mlkem1024nistp384-sha384}. */
    public static boolean isSupported384() {
        return Variant.P384.isSupported();
    }

    /** Named factory for the {@code mlkem768nistp256-sha256} key exchange. */
    public static final class Factory256 implements Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            return Variant.P256.create();
        }

        @Override
        public String getName() {
            return Variant.P256.name;
        }
    }

    /** Named factory for the {@code mlkem1024nistp384-sha384} key exchange. */
    public static final class Factory384 implements Factory.Named<KeyExchange> {
        @Override
        public KeyExchange create() {
            return Variant.P384.create();
        }

        @Override
        public String getName() {
            return Variant.P384.name;
        }
    }
}
