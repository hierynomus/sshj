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

import com.hierynomus.sshj.test.BouncyCastle;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.common.Factory;
import org.junit.jupiter.api.Test;

import java.security.Security;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class MLKEMHybridAvailabilityTest {

    private static final List<String> HYBRID_METHODS = Arrays.asList(
            "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384");

    @Test
    void defaultConfigOmitsHybridMethodsWithoutMlKem() {
        assumeFalse(BouncyCastle.isPresent() || Arrays.stream(Security.getProviders())
                        .anyMatch(provider -> provider.getService("KEM", "ML-KEM") != null),
                "Requires a runtime without an ML-KEM provider");
        final Set<String> advertised = advertisedKeyExchangeMethods();
        for (String method : HYBRID_METHODS) {
            assertFalse(advertised.contains(method), () -> "Default config must omit " + method + " without ML-KEM");
        }
    }

    private static Set<String> advertisedKeyExchangeMethods() {
        return new DefaultConfig().getKeyExchangeFactories().stream()
                .map(Factory.Named::getName)
                .collect(Collectors.toSet());
    }
}
