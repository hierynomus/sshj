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
package com.hierynomus.sshj.signature;

import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.signature.AbstractSignature;
import net.schmizz.sshj.signature.Signature;

import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Pure ML-DSA signatures (FIPS 204) with an empty context, as {@code ssh-mldsa-44}, {@code ssh-mldsa-65} and
 * {@code ssh-mldsa-87} (draft-sfluhrer-ssh-mldsa). Needs a JCA provider for ML-DSA: Bouncy Castle, or the JDK's own
 * in Java 24+ and recent Java 17 and 21 updates.
 */
public class SignatureMLDSA extends AbstractSignature {

    /** The ML-DSA parameter sets, with their SSH names and the sizes of their raw keys and signatures. */
    public enum ParameterSet {
        MLDSA44("ssh-mldsa-44", "ML-DSA-44", 1312, 2420, 0x11),
        MLDSA65("ssh-mldsa-65", "ML-DSA-65", 1952, 3309, 0x12),
        MLDSA87("ssh-mldsa-87", "ML-DSA-87", 2592, 4627, 0x13);

        private final String sshName;
        private final String jcaName;
        private final int publicKeyLength;
        private final int signatureLength;
        /** DER SubjectPublicKeyInfo up to the raw key: SEQUENCE { AlgorithmIdentifier { OID }, BIT STRING { 0 } }. */
        private final byte[] spkiPrefix;
        /** DER of the OID 2.16.840.1.101.3.4.3.{17,18,19}, which also identifies the private key encoding. */
        private final byte[] oid;

        ParameterSet(String sshName, String jcaName, int publicKeyLength, int signatureLength, int oidLastArc) {
            this.sshName = sshName;
            this.jcaName = jcaName;
            this.publicKeyLength = publicKeyLength;
            this.signatureLength = signatureLength;
            this.oid = new byte[]{0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) oidLastArc};
            final int bitString = publicKeyLength + 1;
            final int sequence = 2 + oid.length + 4 + bitString;
            this.spkiPrefix = new byte[]{
                    0x30, (byte) 0x82, (byte) (sequence >> 8), (byte) sequence,
                    0x30, (byte) oid.length,
                    0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) oidLastArc,
                    0x03, (byte) 0x82, (byte) (bitString >> 8), (byte) bitString, 0x00};
        }

        public String getSshName() {
            return sshName;
        }

        public int getPublicKeyLength() {
            return publicKeyLength;
        }

        public int getSignatureLength() {
            return signatureLength;
        }

        /** Whether the runtime can verify and create signatures with this parameter set. */
        public boolean isSupported() {
            return SecurityUtils.isAlgorithmAvailable("Signature", jcaName)
                    && SecurityUtils.isAlgorithmAvailable("KeyFactory", "ML-DSA");
        }

        /** Decodes the raw public key of the SSH key blob. */
        public PublicKey decodePublicKey(byte[] raw) throws GeneralSecurityException {
            if (raw.length != publicKeyLength) {
                throw new InvalidKeyException(sshName + " public key must be " + publicKeyLength + " bytes, got "
                        + raw.length);
            }
            final byte[] spki = Arrays.copyOf(spkiPrefix, spkiPrefix.length + raw.length);
            System.arraycopy(raw, 0, spki, spkiPrefix.length, raw.length);
            return SecurityUtils.getKeyFactory("ML-DSA").generatePublic(new X509EncodedKeySpec(spki));
        }

        /** The raw public key that goes in the SSH key blob. */
        public byte[] encodePublicKey(PublicKey key) {
            final byte[] spki = key.getEncoded();
            if (spki.length != spkiPrefix.length + publicKeyLength
                    || !Arrays.equals(Arrays.copyOf(spki, spkiPrefix.length), spkiPrefix)) {
                throw new SSHRuntimeException("Not an " + jcaName + " public key: " + key.getAlgorithm());
            }
            return Arrays.copyOfRange(spki, spkiPrefix.length, spki.length);
        }

        /** Whether {@code key} is an ML-DSA public or private key of this parameter set. */
        public boolean isMyKey(Key key) {
            final String algorithm = key.getAlgorithm();
            if (algorithm == null || !algorithm.startsWith("ML-DSA")) {
                return false;
            }
            final byte[] encoded = key.getEncoded();
            return encoded != null && indexOf(encoded, oid) >= 0;
        }

        private static int indexOf(byte[] data, byte[] part) {
            outer:
            for (int i = 0; i <= data.length - part.length; i++) {
                for (int j = 0; j < part.length; j++) {
                    if (data[i + j] != part[j]) {
                        continue outer;
                    }
                }
                return i;
            }
            return -1;
        }
    }

    public static class Factory implements net.schmizz.sshj.common.Factory.Named<Signature> {
        private final ParameterSet parameterSet;

        public Factory(ParameterSet parameterSet) {
            this.parameterSet = parameterSet;
        }

        @Override
        public String getName() {
            return parameterSet.sshName;
        }

        @Override
        public Signature create() {
            return new SignatureMLDSA(parameterSet);
        }
    }

    private final ParameterSet parameterSet;

    SignatureMLDSA(ParameterSet parameterSet) {
        super(parameterSet.jcaName, parameterSet.sshName);
        this.parameterSet = parameterSet;
    }

    @Override
    public byte[] encode(byte[] signature) {
        return signature;
    }

    @Override
    public boolean verify(byte[] sig) {
        final byte[] blob = extractSig(sig, parameterSet.sshName);
        // The draft requires checking the length before verifying.
        if (blob.length != parameterSet.signatureLength) {
            return false;
        }
        try {
            return signature.verify(blob);
        } catch (SignatureException e) {
            throw new SSHRuntimeException(e);
        }
    }
}
