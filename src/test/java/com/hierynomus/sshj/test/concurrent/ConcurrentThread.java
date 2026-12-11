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
package com.hierynomus.sshj.test.concurrent;

/**
 * Identifies the thread running a {@link ConcurrentTest} method; declare it as a parameter of the test method.
 */
public final class ConcurrentThread {

    private final int index;
    private final int round;

    ConcurrentThread(int index, int round) {
        this.index = index;
        this.round = round;
    }

    /** @return the index of this thread in its round, from {@code 0} to {@link ConcurrentTest#threads()} - 1 */
    public int index() {
        return index;
    }

    /** @return the round this thread runs in, from {@code 1} to {@link ConcurrentTest#rounds()} */
    public int round() {
        return round;
    }

    @Override
    public String toString() {
        return "thread " + index + " of round " + round;
    }
}
