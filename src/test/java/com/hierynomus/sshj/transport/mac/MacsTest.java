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
package com.hierynomus.sshj.transport.mac;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** The names sshj sends must be the ones servers know, or the MAC can never be negotiated. */
public class MacsTest {

    @Test
    public void sha1TruncatedEncryptThenMacUsesTheOpenSshName() {
        assertEquals("hmac-sha1-96-etm@openssh.com", Macs.HMACSHA196Etm().getName());
    }

    @Test
    public void nameSaysEncryptThenMacExactlyWhenTheMacIs() throws Exception {
        final List<String> wrong = new ArrayList<>();
        for (Macs.Factory factory : allFactories()) {
            final boolean namedEtm = factory.getName().endsWith("-etm@openssh.com");
            final boolean etm = factory.create().isEtm();
            if (namedEtm != etm) {
                wrong.add(factory.getName() + (etm ? " is encrypt-then-MAC" : " is not encrypt-then-MAC"));
            }
        }

        assertEquals(new ArrayList<String>(), wrong);
    }

    private static List<Macs.Factory> allFactories() throws Exception {
        final List<Macs.Factory> factories = new ArrayList<>();
        for (Method m : Macs.class.getDeclaredMethods()) {
            if (Modifier.isStatic(m.getModifiers()) && m.getReturnType() == Macs.Factory.class && m.getParameterCount() == 0) {
                factories.add((Macs.Factory) m.invoke(null));
            }
        }
        assertFalse(factories.isEmpty());
        return factories;
    }
}
