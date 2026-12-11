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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.platform.testkit.engine.EngineTestKit;
import org.junit.platform.testkit.engine.Events;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;
import static org.junit.platform.testkit.engine.EventConditions.displayName;
import static org.junit.platform.testkit.engine.EventConditions.event;
import static org.junit.platform.testkit.engine.EventConditions.finishedSuccessfully;
import static org.junit.platform.testkit.engine.EventConditions.finishedWithFailure;
import static org.junit.platform.testkit.engine.TestExecutionResultConditions.instanceOf;
import static org.junit.platform.testkit.engine.TestExecutionResultConditions.message;
import static org.junit.platform.testkit.engine.TestExecutionResultConditions.suppressed;

public class ConcurrentTestExtensionTest {

    /** Enables the sample classes below only while they run through the test kit, not when run on their own. */
    private static final String SAMPLES_ENABLED =
            "com.hierynomus.sshj.test.concurrent.ConcurrentTestExtensionTest#samplesEnabled";

    private static volatile boolean runningSamples;

    private final CountDownLatch allStarted = new CountDownLatch(4);
    private final Set<Integer> indices = ConcurrentHashMap.newKeySet();

    @ConcurrentTest(threads = 4, rounds = 2)
    void runsAllThreadsOfARoundAtOnce(ConcurrentThread thread) throws InterruptedException {
        allStarted.countDown();
        assertThat(allStarted.await(10, TimeUnit.SECONDS)).as("all threads running at once").isTrue();
        assertThat(thread.index()).isBetween(0, 3);
        assertThat(indices.add(thread.index())).as("index of %s is unique", thread).isTrue();
    }

    @Test
    void runsEachRoundAsAnInvocation() {
        runSample(Rounds.class).assertThatEvents().haveExactly(1,
                        event(displayName("passes round 1 of 3 (2 threads)"), finishedSuccessfully()))
                .haveExactly(1, event(displayName("passes round 2 of 3 (2 threads)"), finishedSuccessfully()))
                .haveExactly(1, event(displayName("passes round 3 of 3 (2 threads)"), finishedSuccessfully()));
    }

    @Test
    void failsWithTheExceptionOfAThread() {
        runSample(Failing.class).assertThatEvents().haveExactly(1,
                event(finishedWithFailure(instanceOf(IllegalStateException.class), message("thread 1 failed"))));
    }

    @Test
    void failsWithAllExceptionsWhenSeveralThreadsFail() {
        runSample(AllFailing.class).assertThatEvents().haveExactly(1,
                event(finishedWithFailure(instanceOf(IllegalStateException.class),
                        suppressed(0, instanceOf(IllegalStateException.class)))));
    }

    @Test
    void failsWithAThreadDumpWhenAThreadDoesNotFinish() {
        runSample(Hanging.class).assertThatEvents().haveExactly(1, event(finishedWithFailure(
                instanceOf(AssertionError.class),
                message(m -> m.startsWith("concurrent-test-hangs-round-1-thread-1 did not finish within 500 ms")
                        // The stuck thread's stack, with where it is waiting
                        && m.contains("\"concurrent-test-hangs-round-1-thread-1\" TIMED_WAITING")
                        && m.contains("java.lang.Thread.sleep")))));
    }

    static boolean samplesEnabled() {
        return runningSamples;
    }

    private static Events runSample(Class<?> sample) {
        runningSamples = true;
        try {
            return EngineTestKit.engine("junit-jupiter").selectors(selectClass(sample)).execute().testEvents();
        } finally {
            runningSamples = false;
        }
    }

    @EnabledIf(SAMPLES_ENABLED)
    static class Rounds {
        @ConcurrentTest(rounds = 3)
        void passes(ConcurrentThread thread) {
            assertThat(thread.round()).isBetween(1, 3);
        }
    }

    @EnabledIf(SAMPLES_ENABLED)
    static class Failing {
        @ConcurrentTest
        void fails(ConcurrentThread thread) {
            if (thread.index() == 1) {
                throw new IllegalStateException("thread 1 failed");
            }
        }
    }

    @EnabledIf(SAMPLES_ENABLED)
    static class AllFailing {
        @ConcurrentTest
        void fails(ConcurrentThread thread) {
            throw new IllegalStateException(thread + " failed");
        }
    }

    @EnabledIf(SAMPLES_ENABLED)
    static class Hanging {
        @ConcurrentTest(timeoutMs = 500)
        void hangs(ConcurrentThread thread) throws InterruptedException {
            if (thread.index() == 1) {
                Thread.sleep(TimeUnit.MINUTES.toMillis(1));
            }
        }
    }
}
