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
import net.schmizz.sshj.common.SshjKEM;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** FIPS 203 ML-KEM key operations. */
final class MLKEM implements KeyExchangeKEM {

    static final int SHARED_SECRET_LENGTH = 32;

    private static final String KEM_ALGORITHM = "ML-KEM";

    enum ParameterSet {
        MLKEM512("ML-KEM-512", 800, 768, 1),
        MLKEM768("ML-KEM-768", 1184, 1088, 2),
        MLKEM1024("ML-KEM-1024", 1568, 1568, 3);

        final int publicKeyLength;
        final int ciphertextLength;
        private final String keyAlgorithm;
        private final byte[] publicKeyPrefix;

        ParameterSet(String keyAlgorithm, int publicKeyLength, int ciphertextLength, int oidSuffix) {
            this.keyAlgorithm = keyAlgorithm;
            this.publicKeyLength = publicKeyLength;
            this.ciphertextLength = ciphertextLength;
            this.publicKeyPrefix = subjectPublicKeyInfoPrefix(publicKeyLength, oidSuffix);
        }

        boolean isSupported() {
            return SecurityUtils.isAlgorithmAvailable("KeyPairGenerator", keyAlgorithm)
                    && SecurityUtils.isAlgorithmAvailable("KeyFactory", keyAlgorithm)
                    && SecurityUtils.isAlgorithmAvailable("KEM", KEM_ALGORITHM);
        }
    }

    private final ParameterSet parameterSet;
    private PrivateKey privateKey;

    MLKEM(ParameterSet parameterSet) {
        this.parameterSet = parameterSet;
    }

    @Override
    public int getPublicKeyLength() {
        return parameterSet.publicKeyLength;
    }

    @Override
    public int getCiphertextLength() {
        return parameterSet.ciphertextLength;
    }

    @Override
    public byte[] generateKeyPair() throws GeneralSecurityException {
        final KeyPair keyPair = SecurityUtils.getKeyPairGenerator(parameterSet.keyAlgorithm).generateKeyPair();
        final byte[] encoded = keyPair.getPublic().getEncoded();
        final byte[] prefix = parameterSet.publicKeyPrefix;
        if (encoded == null || encoded.length != prefix.length + parameterSet.publicKeyLength
                || !Arrays.equals(prefix, Arrays.copyOf(encoded, prefix.length))) {
            throw new GeneralSecurityException("Unexpected " + parameterSet.keyAlgorithm + " public key encoding");
        }
        privateKey = keyPair.getPrivate();
        return Arrays.copyOfRange(encoded, prefix.length, encoded.length);
    }

    @Override
    public byte[] decapsulate(byte[] ciphertext) throws GeneralSecurityException {
        if (privateKey == null) {
            throw new GeneralSecurityException(parameterSet.keyAlgorithm + " key pair has not been generated");
        }
        if (ciphertext == null || ciphertext.length != parameterSet.ciphertextLength) {
            throw new GeneralSecurityException(parameterSet.keyAlgorithm
                    + " ciphertext length must be " + parameterSet.ciphertextLength + " bytes");
        }
        final byte[] secret = SecurityUtils.getKEM(KEM_ALGORITHM).decapsulate(privateKey, ciphertext);
        if (secret == null || secret.length != SHARED_SECRET_LENGTH) {
            throw new GeneralSecurityException("Unexpected " + parameterSet.keyAlgorithm + " shared secret length");
        }
        return secret;
    }

    static SshjKEM.Encapsulated encapsulate(ParameterSet parameterSet, byte[] peerPublicKey)
            throws GeneralSecurityException {
        if (peerPublicKey == null || peerPublicKey.length != parameterSet.publicKeyLength) {
            throw new GeneralSecurityException(parameterSet.keyAlgorithm
                    + " public key length must be " + parameterSet.publicKeyLength + " bytes");
        }
        final byte[] prefix = parameterSet.publicKeyPrefix;
        final byte[] encoded = Arrays.copyOf(prefix, prefix.length + peerPublicKey.length);
        System.arraycopy(peerPublicKey, 0, encoded, prefix.length, peerPublicKey.length);
        final PublicKey publicKey = SecurityUtils.getKeyFactory(parameterSet.keyAlgorithm)
                .generatePublic(new X509EncodedKeySpec(encoded));
        return SecurityUtils.getKEM(KEM_ALGORITHM).encapsulate(publicKey);
    }

    /**
     * RFC 9935 uses a parameter-set OID (2.16.840.1.101.3.4.4.x) and puts the raw key
     * in an unpadded BIT STRING. The sizes of all three parameter sets use
     * two-byte DER lengths for the BIT STRING and the outer SEQUENCE.
     */
    private static byte[] subjectPublicKeyInfoPrefix(int publicKeyLength, int oidSuffix) {
        final int bitStringLength = 1 + publicKeyLength; // Includes the unused-bits count.
        final int sequenceLength = 13 + 4 + bitStringLength; // AlgorithmIdentifier and BIT STRING header.
        return new byte[] {
                0x30, (byte) 0x82, (byte) (sequenceLength >>> 8), (byte) sequenceLength,
                0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, (byte) oidSuffix,
                0x03, (byte) 0x82, (byte) (bitStringLength >>> 8), (byte) bitStringLength, 0x00,
        };
    }
}
