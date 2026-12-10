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
package com.hierynomus.sshj.test;

import net.schmizz.sshj.transport.kex.SNTRUP761X25519SHA512;

/**
 * Conditions for tests that need sntrup761, for use with {@code @DisabledIf} / {@code @EnabledIf}. Only Bouncy
 * Castle implements sntrup761, so without it the key exchange is not offered.
 */
public final class SNTRUP {
    /** {@code @DisabledIf} condition: sntrup761 is not reachable. */
    public static final String UNSUPPORTED = "com.hierynomus.sshj.test.SNTRUP#isUnsupported";

    /** {@code @EnabledIf} condition: sntrup761 is reachable. */
    public static final String SUPPORTED = "com.hierynomus.sshj.test.SNTRUP#isSupported";

    public static final String REASON = "Requires sntrup761, which needs Bouncy Castle";

    private SNTRUP() {
    }

    public static boolean isSupported() {
        return SNTRUP761X25519SHA512.isSupported();
    }

    public static boolean isUnsupported() {
        return !isSupported();
    }
}
