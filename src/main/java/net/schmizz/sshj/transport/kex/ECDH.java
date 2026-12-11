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

import com.hierynomus.sshj.common.KeyAlgorithm;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.SSHRuntimeException;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.transport.random.Random;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.util.Arrays;

import static com.hierynomus.sshj.secg.SecgUtils.getDecoded;
import static com.hierynomus.sshj.secg.SecgUtils.getEncoded;

public class ECDH extends DHBase {

    private static final String ALGORITHM = "ECDH";

    private ECParameterSpec ecParameterSpec;

    public ECDH() {
        super(KeyAlgorithm.EC_BC, ALGORITHM);
    }

    static boolean isSupported(String curve) {
        if (!SecurityUtils.isAlgorithmAvailable("KeyAgreement", ALGORITHM)
                || !SecurityUtils.isAlgorithmAvailable("KeyFactory", KeyAlgorithm.EC_BC)) {
            return false;
        }
        try {
            SecurityUtils.getKeyPairGenerator(KeyAlgorithm.EC_BC).initialize(new ECGenParameterSpec(curve));
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public void init(AlgorithmParameterSpec params, Factory<Random> randomFactory) throws GeneralSecurityException {
        generator.initialize(params);
        KeyPair keyPair = generator.generateKeyPair();
        agreement.init(keyPair.getPrivate());
        ECPublicKey ecPublicKey = (ECPublicKey) keyPair.getPublic();
        this.ecParameterSpec = ecPublicKey.getParams();
        ECPoint w = ecPublicKey.getW();
        byte[] encoded = getEncoded(w, ecParameterSpec.getCurve());
        setE(encoded);
    }

    @Override
    public void computeK(byte[] f) throws GeneralSecurityException {
        setK(new BigInteger(1, agree(getDecoded(f, ecParameterSpec.getCurve()))));
    }

    /** Returns the fixed-width, big-endian result of ECDH on a NIST prime-field curve. */
    byte[] computeSharedSecret(byte[] peerPublicKey) throws GeneralSecurityException {
        final EllipticCurve curve = ecParameterSpec.getCurve();
        if (!(curve.getField() instanceof ECFieldFp) || ecParameterSpec.getCofactor() != 1) {
            throw new InvalidKeyException("Expected ECDH on a cofactor-one prime-field curve");
        }
        final BigInteger p = ((ECFieldFp) curve.getField()).getP();
        final int fieldBytes = (p.bitLength() + 7) / 8;
        final ECPoint peerPoint = decodePeerPoint(peerPublicKey, curve, p, fieldBytes);
        validatePrimeFieldPoint(peerPoint, curve, p);

        final byte[] sharedSecret = agree(peerPoint);
        if (sharedSecret.length != fieldBytes) {
            throw new GeneralSecurityException("ECDH provider returned a shared secret of unexpected length");
        }
        return sharedSecret;
    }

    private static ECPoint decodePeerPoint(byte[] encoded, EllipticCurve curve, BigInteger p, int fieldBytes)
            throws InvalidKeyException {
        if (encoded.length == fieldBytes + 1 && (encoded[0] == 0x02 || encoded[0] == 0x03)) {
            // P-256 and P-384 have primes p congruent to 3 modulo 4, so SEC 1's
            // square root of the public value y² can be computed as (y²)^((p+1)/4).
            if (!p.testBit(0) || !p.testBit(1)) {
                throw new InvalidKeyException("Compressed ECDH point uses an unsupported field");
            }
            final BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, encoded.length));
            BigInteger y = expectedYSquared(x, curve, p).modPow(p.add(BigInteger.ONE).shiftRight(2), p);
            if (y.testBit(0) != (encoded[0] == 0x03)) {
                y = p.subtract(y);
            }
            return new ECPoint(x, y);
        }
        try {
            return getDecoded(encoded, curve);
        } catch (SSHRuntimeException e) {
            throw new InvalidKeyException("Invalid ECDH public key encoding", e);
        }
    }

    private static void validatePrimeFieldPoint(ECPoint point, EllipticCurve curve, BigInteger p)
            throws InvalidKeyException {
        // The decoder accepts finite points only. For the cofactor-one NIST curves, every
        // such point on the curve belongs to the group generated by the curve's base point.
        final BigInteger x = point.getAffineX();
        final BigInteger y = point.getAffineY();
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            throw new InvalidKeyException("ECDH public key coordinate is out of range");
        }
        if (!y.multiply(y).mod(p).equals(expectedYSquared(x, curve, p))) {
            throw new InvalidKeyException("ECDH public key is not on the curve");
        }
    }

    private static BigInteger expectedYSquared(BigInteger x, EllipticCurve curve, BigInteger p) {
        return x.multiply(x.multiply(x).add(curve.getA())).add(curve.getB()).mod(p);
    }

    private byte[] agree(ECPoint peerPoint) throws GeneralSecurityException {
        KeyFactory keyFactory = SecurityUtils.getKeyFactory(KeyAlgorithm.EC_BC);
        ECPublicKeySpec keySpec = new ECPublicKeySpec(peerPoint, ecParameterSpec);
        PublicKey yourPubKey = keyFactory.generatePublic(keySpec);
        agreement.doPhase(yourPubKey, true);
        return agreement.generateSecret();
    }

}
