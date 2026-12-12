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

import net.schmizz.sshj.common.MLDSA44Ed25519;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.signature.AbstractSignature;
import net.schmizz.sshj.signature.Signature;

import java.security.SignatureException;

public final class SignatureMLDSA44Ed25519 extends AbstractSignature {
    private static final int SIGNATURE_LENGTH = 2420 + 64; // ML-DSA-44 followed by Ed25519

    public static final class Factory implements net.schmizz.sshj.common.Factory.Named<Signature> {
        @Override
        public String getName() {
            return KeyType.MLDSA44_ED25519.toString();
        }

        @Override
        public Signature create() {
            return new SignatureMLDSA44Ed25519();
        }
    }

    public SignatureMLDSA44Ed25519() {
        super(MLDSA44Ed25519.JCA_NAME, KeyType.MLDSA44_ED25519.toString());
    }

    @Override
    public byte[] encode(byte[] signature) {
        return signature;
    }

    @Override
    public boolean verify(byte[] sig) {
        final byte[] blob = extractSig(sig, getSignatureName());
        if (blob.length != SIGNATURE_LENGTH) {
            return false;
        }
        try {
            return signature.verify(blob);
        } catch (SignatureException e) {
            throw new SSHRuntimeException(e);
        }
    }
}
