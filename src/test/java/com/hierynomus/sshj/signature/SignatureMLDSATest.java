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

import com.hierynomus.sshj.signature.SignatureMLDSA.ParameterSet;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.signature.Signature;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

public class SignatureMLDSATest {

    private static final byte[] DATA = "exchange hash".getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void publicKeyBlobHoldsTheRawKey(ParameterSet set) throws Exception {
        final KeyPair keyPair = generate(set);
        final KeyType keyType = KeyType.fromString(set.getSshName());

        assertEquals(keyType, KeyType.fromKey(keyPair.getPublic()));
        assertEquals(keyType, KeyType.fromKey(keyPair.getPrivate()));

        final byte[] blob = new Buffer.PlainBuffer().putPublicKey(keyPair.getPublic()).getCompactData();
        final Buffer.PlainBuffer fields = new Buffer.PlainBuffer(blob);
        assertEquals(set.getSshName(), fields.readString());
        assertEquals(set.getPublicKeyLength(), fields.readBytes().length);
        assertEquals(0, fields.available());

        final PublicKey decoded = new Buffer.PlainBuffer(blob).readPublicKey();
        assertArrayEquals(keyPair.getPublic().getEncoded(), decoded.getEncoded());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void verifiesOwnSignature(ParameterSet set) throws Exception {
        final KeyPair keyPair = generate(set);
        final byte[] raw = sign(set, keyPair, DATA);
        assertEquals(set.getSignatureLength(), raw.length);

        assertTrue(verify(set, keyPair.getPublic(), DATA, sigBlob(set.getSshName(), raw)));
        assertFalse(verify(set, keyPair.getPublic(), "other data".getBytes(StandardCharsets.UTF_8),
                sigBlob(set.getSshName(), raw)));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void rejectsSignatureOfWrongLength(ParameterSet set) throws Exception {
        final KeyPair keyPair = generate(set);
        final byte[] raw = sign(set, keyPair, DATA);

        assertFalse(verify(set, keyPair.getPublic(), DATA, sigBlob(set.getSshName(), Arrays.copyOf(raw, raw.length - 1))));
        assertFalse(verify(set, keyPair.getPublic(), DATA, sigBlob(set.getSshName(), Arrays.copyOf(raw, raw.length + 1))));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void rejectsSignatureOfOtherAlgorithm(ParameterSet set) throws Exception {
        final KeyPair keyPair = generate(set);
        final byte[] raw = sign(set, keyPair, DATA);

        assertThrows(SSHRuntimeException.class,
                () -> verify(set, keyPair.getPublic(), DATA, sigBlob("ssh-ed25519", raw)));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void rejectsPublicKeyOfWrongLength(ParameterSet set) {
        assertThrows(InvalidKeyException.class, () -> set.decodePublicKey(new byte[set.getPublicKeyLength() - 1]));
    }

    private static KeyPair generate(ParameterSet set) throws Exception {
        assumeTrue(set.isSupported(), "Requires a JCA provider for ML-DSA");
        return SecurityUtils.getKeyPairGenerator(jcaName(set)).generateKeyPair();
    }

    private static String jcaName(ParameterSet set) {
        return "ML-DSA-" + set.getSshName().substring("ssh-mldsa-".length());
    }

    private static byte[] sign(ParameterSet set, KeyPair keyPair, byte[] data) {
        final Signature signer = new SignatureMLDSA.Factory(set).create();
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        return signer.encode(signer.sign());
    }

    private static boolean verify(ParameterSet set, PublicKey key, byte[] data, byte[] sigBlob) {
        final Signature verifier = new SignatureMLDSA.Factory(set).create();
        verifier.initVerify(key);
        verifier.update(data);
        return verifier.verify(sigBlob);
    }

    private static byte[] sigBlob(String name, byte[] raw) {
        return new Buffer.PlainBuffer().putString(name).putBytes(raw).getCompactData();
    }
}
