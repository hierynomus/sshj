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

import org.junit.jupiter.api.TestTemplate;
import org.junit.jupiter.api.extension.ExtendWith;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Runs the annotated test method on several threads at once, released together from a barrier so that they really
 * overlap, for one or more rounds.
 * <p/>
 * Each round is a separate test invocation, with its own test instance and {@code @BeforeEach} and {@code @AfterEach}
 * runs, so threads of a round share the instance's fields. Declare a {@link ConcurrentThread} parameter to tell the
 * threads apart, e.g. to give each its own role.
 * <p/>
 * A round fails if any of its threads throws, or if not all of them finish within {@link #timeoutMs()}. A timeout
 * reports a dump of all threads in the JVM, with the locks they hold and wait for, to show where it got stuck.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@TestTemplate
@ExtendWith(ConcurrentTestExtension.class)
public @interface ConcurrentTest {

    /** @return the number of threads that run the test method in each round */
    int threads() default 2;

    /** @return the number of rounds */
    int rounds() default 1;

    /** @return how long the threads of a round may take together, in milliseconds */
    long timeoutMs() default 60_000;
}
