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
package net.schmizz.sshj.common;

import com.hierynomus.sshj.common.KeyAlgorithm;
import com.hierynomus.sshj.secg.SecgUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECPoint;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

class ECDSAVariationsAdapter {

    private final static String BASE_ALGORITHM_NAME = "ecdsa-sha2-nistp";

    private final static Logger log = LoggerFactory.getLogger(ECDSAVariationsAdapter.class);

    public final static Map<String, String> SUPPORTED_CURVES = new HashMap<>();
    public final static Map<String, ECDSACurve> NIST_CURVES = new HashMap<>();

    static {
        NIST_CURVES.put("256", ECDSACurve.SECP256R1);
        NIST_CURVES.put("384", ECDSACurve.SECP384R1);
        NIST_CURVES.put("521", ECDSACurve.SECP521R1);

        SUPPORTED_CURVES.put("256", "nistp256");
        SUPPORTED_CURVES.put("384", "nistp384");
        SUPPORTED_CURVES.put("521", "nistp521");
    }

    static PublicKey readPubKeyFromBuffer(Buffer<?> buf, String variation) throws GeneralSecurityException {
        String algorithm = BASE_ALGORITHM_NAME + variation;
        try {
            // final String algo = buf.readString(); it has been already read
            final String curveName = buf.readString();
            // readBytes bounds the length and checks the bytes are there before allocating: the key comes from
            // the server, before it is verified.
            final byte[] q = buf.readBytes();
            // An uncompressed point: 0x04, then x and y of equal length.
            if (q.length < 3 || q.length % 2 == 0 || q[0] != 0x04) {
                throw new GeneralSecurityException("Invalid ECDSA public key point of " + q.length + " bytes");
            }
            final int coordinateLength = (q.length - 1) / 2;
            final byte[] x = Arrays.copyOfRange(q, 1, 1 + coordinateLength);
            final byte[] y = Arrays.copyOfRange(q, 1 + coordinateLength, q.length);
            if (log.isDebugEnabled()) {
                log.debug(String.format("Key algo: %s, Key curve: %s, Key Len: %s\nx: %s\ny: %s",
                        algorithm, curveName, q.length, Arrays.toString(x), Arrays.toString(y)));
            }

            if (!SUPPORTED_CURVES.containsValue(curveName)) {
                throw new GeneralSecurityException(String.format("Unknown curve %s", curveName));
            }

            final BigInteger bigX = new BigInteger(1, x);
            final BigInteger bigY = new BigInteger(1, y);
            final ECPoint point = new ECPoint(bigX, bigY);
            final ECDSACurve ecdsaCurve = NIST_CURVES.get(variation);
            return ECDSAKeyFactory.getPublicKey(point, ecdsaCurve);
        } catch (Exception ex) {
            throw new GeneralSecurityException(ex);
        }
    }

    static void writePubKeyContentsIntoBuffer(PublicKey pk, Buffer<?> buf) {
        final ECPublicKey ecdsa = (ECPublicKey) pk;
        byte[] encoded = SecgUtils.getEncoded(ecdsa.getW(), ecdsa.getParams().getCurve());

        buf.putString("nistp" + (fieldSizeFromKey(ecdsa)))
            .putBytes(encoded);
    }

    static boolean isECKeyWithFieldSize(Key key, int fieldSize) {
        return (KeyAlgorithm.ECDSA.equals(key.getAlgorithm()) || KeyAlgorithm.EC_KEYSTORE.equals(key.getAlgorithm()))
                && key instanceof ECKey
                && fieldSizeFromKey((ECKey) key) == fieldSize;
    }

    private static int fieldSizeFromKey(ECKey ecPublicKey) {
        return ecPublicKey.getParams().getCurve().getField().getFieldSize();
    }
}
