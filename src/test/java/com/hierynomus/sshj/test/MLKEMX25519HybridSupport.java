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

import net.schmizz.sshj.transport.kex.MLKEM768X25519SHA256;

/**
 * Conditions for tests that need the ML-KEM-768/X25519 hybrid, for use with
 * {@code @DisabledIf} / {@code @EnabledIf}.
 */
public final class MLKEMX25519HybridSupport {
    /** {@code @DisabledIf} condition: the ML-KEM-768/X25519 hybrid is unavailable. */
    public static final String UNSUPPORTED = "com.hierynomus.sshj.test.MLKEMX25519HybridSupport#isUnsupported";

    /** {@code @EnabledIf} condition: the ML-KEM-768/X25519 hybrid is available. */
    public static final String SUPPORTED = "com.hierynomus.sshj.test.MLKEMX25519HybridSupport#isSupported";

    public static final String REASON = "Requires ML-KEM-768 and X25519 support";

    private MLKEMX25519HybridSupport() {
    }

    public static boolean isSupported() {
        return MLKEM768X25519SHA256.isSupported();
    }

    public static boolean isUnsupported() {
        return !isSupported();
    }
}
