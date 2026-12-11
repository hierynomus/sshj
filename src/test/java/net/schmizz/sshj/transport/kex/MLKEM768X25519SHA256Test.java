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

import com.hierynomus.sshj.test.MLKEMX25519HybridSupport;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.common.Factory;
import net.schmizz.sshj.common.SecurityUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

public class MLKEM768X25519SHA256Test {

    @Test
    public void factoryHasIanaName() {
        assertEquals("mlkem768x25519-sha256", new MLKEM768X25519SHA256.Factory().getName());
    }

    @ParameterizedTest
    @ValueSource(strings = {"KeyPairGenerator", "KeyAgreement", "KeyFactory"})
    public void requiresEachX25519Service(String missingService) {
        assumeTrue(MLKEM768X25519SHA256.isSupported(), MLKEMX25519HybridSupport.REASON);
        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class, CALLS_REAL_METHODS)) {
            securityUtils.when(() -> SecurityUtils.isAlgorithmAvailable(missingService, "X25519")).thenReturn(false);
            assertFalse(MLKEM768X25519SHA256.isSupported());
            assertThrows(IllegalStateException.class, () -> new MLKEM768X25519SHA256.Factory().create());
        }
    }

    @Test
    @DisabledIf(value = MLKEMX25519HybridSupport.UNSUPPORTED, disabledReason = MLKEMX25519HybridSupport.REASON)
    public void factoryProducesFreshInstances() {
        final MLKEM768X25519SHA256.Factory factory = new MLKEM768X25519SHA256.Factory();
        final KeyExchange first = factory.create();
        final KeyExchange second = factory.create();

        assertInstanceOf(MLKEM768X25519SHA256.class, first);
        assertInstanceOf(MLKEM768X25519SHA256.class, second);
        assertNotSame(first, second);
    }

    @Test
    @EnabledIf(value = MLKEMX25519HybridSupport.SUPPORTED, disabledReason = MLKEMX25519HybridSupport.REASON)
    public void registeredFirstInDefaultConfigWhenSupported() {
        final List<Factory.Named<KeyExchange>> factories = new DefaultConfig().getKeyExchangeFactories();
        assertEquals("mlkem768x25519-sha256", factories.get(0).getName());
    }

    @Test
    @DisabledIf(value = MLKEMX25519HybridSupport.SUPPORTED, disabledReason = "ML-KEM-768/X25519 is supported on this runtime")
    public void notAdvertisedInDefaultConfigWhenUnsupported() {
        for (final Factory.Named<KeyExchange> factory : new DefaultConfig().getKeyExchangeFactories()) {
            assertNotEquals("mlkem768x25519-sha256", factory.getName());
        }
    }

    @Test
    @DisabledIf(value = MLKEMX25519HybridSupport.SUPPORTED, disabledReason = "ML-KEM-768/X25519 is supported on this runtime")
    public void factoryRefusesToCreateWhenUnsupported() {
        assertThrows(IllegalStateException.class, () -> new MLKEM768X25519SHA256.Factory().create());
    }
}
