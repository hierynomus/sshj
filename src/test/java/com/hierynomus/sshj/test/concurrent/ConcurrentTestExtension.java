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

import org.junit.jupiter.api.extension.Extension;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.InvocationInterceptor;
import org.junit.jupiter.api.extension.ParameterContext;
import org.junit.jupiter.api.extension.ParameterResolver;
import org.junit.jupiter.api.extension.ReflectiveInvocationContext;
import org.junit.jupiter.api.extension.TestTemplateInvocationContext;
import org.junit.jupiter.api.extension.TestTemplateInvocationContextProvider;
import org.junit.platform.commons.support.AnnotationSupport;
import org.junit.platform.commons.support.ReflectionSupport;

import java.lang.management.LockInfo;
import java.lang.management.ManagementFactory;
import java.lang.management.MonitorInfo;
import java.lang.management.ThreadInfo;
import java.lang.management.ThreadMXBean;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/**
 * Runs {@link ConcurrentTest} methods: provides one invocation per round, and runs each on the configured number of
 * threads.
 */
final class ConcurrentTestExtension implements TestTemplateInvocationContextProvider {

    @Override
    public boolean supportsTestTemplate(ExtensionContext context) {
        return AnnotationSupport.isAnnotated(context.getTestMethod(), ConcurrentTest.class);
    }

    @Override
    public Stream<TestTemplateInvocationContext> provideTestTemplateInvocationContexts(ExtensionContext context) {
        final ConcurrentTest config = AnnotationSupport
                .findAnnotation(context.getRequiredTestMethod(), ConcurrentTest.class).get();
        if (config.threads() < 1 || config.rounds() < 1 || config.timeoutMs() < 1) {
            throw new IllegalArgumentException("threads, rounds and timeoutMs of @ConcurrentTest must be positive");
        }
        return IntStream.rangeClosed(1, config.rounds())
                .mapToObj(round -> new Round(config, context.getRequiredTestMethod().getName(), round));
    }

    /** One round of a {@link ConcurrentTest}, which runs the test method on all its threads. */
    private static final class Round implements TestTemplateInvocationContext, InvocationInterceptor, ParameterResolver {

        private final ConcurrentTest config;
        private final String methodName;
        private final int round;

        Round(ConcurrentTest config, String methodName, int round) {
            this.config = config;
            this.methodName = methodName;
            this.round = round;
        }

        @Override
        public String getDisplayName(int invocationIndex) {
            // With the method name, as reports of some tools, like Gradle's, only show the invocation's name
            return methodName + " round " + round + " of " + config.rounds() + " (" + config.threads() + " threads)";
        }

        @Override
        public List<Extension> getAdditionalExtensions() {
            return Collections.singletonList(this);
        }

        @Override
        public boolean supportsParameter(ParameterContext parameterContext, ExtensionContext extensionContext) {
            return parameterContext.getParameter().getType() == ConcurrentThread.class;
        }

        @Override
        public Object resolveParameter(ParameterContext parameterContext, ExtensionContext extensionContext) {
            // Replaced by each thread's own, see threadArguments()
            return new ConcurrentThread(-1, round);
        }

        @Override
        public void interceptTestTemplateMethod(Invocation<Void> invocation,
                                                ReflectiveInvocationContext<Method> invocationContext,
                                                ExtensionContext extensionContext) throws Throwable {
            // JUnit would invoke the method once on its own thread; invoke it on ours instead
            invocation.skip();
            final Method method = invocationContext.getExecutable();
            final Object target = invocationContext.getTarget().orElse(null);
            final List<Object> arguments = invocationContext.getArguments();

            final CyclicBarrier start = new CyclicBarrier(config.threads());
            final Queue<Throwable> failures = new ConcurrentLinkedQueue<>();
            final List<Thread> threads = new ArrayList<>();
            for (int i = 0; i < config.threads(); i++) {
                final Object[] args = threadArguments(arguments, new ConcurrentThread(i, round));
                final Thread thread = new Thread(() -> {
                    try {
                        start.await();
                        ReflectionSupport.invokeMethod(method, target, args);
                    } catch (Throwable t) {
                        failures.add(t);
                    }
                }, "concurrent-test-" + method.getName() + "-round-" + round + "-thread-" + i);
                // Do not keep the JVM alive for a thread that is stuck
                thread.setDaemon(true);
                threads.add(thread);
            }
            threads.forEach(Thread::start);

            final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(config.timeoutMs());
            for (Thread thread : threads) {
                final long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                if (remainingMs > 0) {
                    thread.join(remainingMs);
                }
            }

            final List<Thread> stuck = threads.stream().filter(Thread::isAlive).collect(Collectors.toList());
            if (!stuck.isEmpty()) {
                final AssertionError timeout = new AssertionError(
                        stuck.stream().map(Thread::getName).collect(Collectors.joining(", "))
                                + " did not finish within " + config.timeoutMs() + " ms\n\n" + threadDump());
                failures.forEach(timeout::addSuppressed);
                stuck.forEach(Thread::interrupt);
                throw timeout;
            }
            final Throwable failure = failures.poll();
            if (failure != null) {
                failures.forEach(failure::addSuppressed);
                throw failure;
            }
        }

        private static Object[] threadArguments(List<Object> arguments, ConcurrentThread thread) {
            return arguments.stream().map(a -> a instanceof ConcurrentThread ? thread : a).toArray();
        }
    }

    /**
     * @return all threads in the JVM with their full stacks, and the monitors and locks they hold and wait for; unlike
     *         {@link ThreadInfo#toString()}, which cuts stacks off after 8 frames
     */
    static String threadDump() {
        final ThreadMXBean threadMXBean = ManagementFactory.getThreadMXBean();
        final StringBuilder dump = new StringBuilder();
        final long[] deadlocked = threadMXBean.findDeadlockedThreads();
        if (deadlocked != null) {
            dump.append("Deadlocked threads:");
            for (ThreadInfo info : threadMXBean.getThreadInfo(deadlocked)) {
                dump.append(" \"").append(info.getThreadName()).append('"');
            }
            dump.append("\n\n");
        }
        for (ThreadInfo info : threadMXBean.dumpAllThreads(true, true)) {
            dump.append('"').append(info.getThreadName()).append("\" ").append(info.getThreadState());
            if (info.getLockName() != null) {
                dump.append(" on ").append(info.getLockName());
            }
            if (info.getLockOwnerName() != null) {
                dump.append(" owned by \"").append(info.getLockOwnerName()).append('"');
            }
            dump.append('\n');
            final StackTraceElement[] stack = info.getStackTrace();
            for (int depth = 0; depth < stack.length; depth++) {
                dump.append("\tat ").append(stack[depth]).append('\n');
                for (MonitorInfo monitor : info.getLockedMonitors()) {
                    if (monitor.getLockedStackDepth() == depth) {
                        dump.append("\t- locked ").append(monitor).append('\n');
                    }
                }
            }
            for (LockInfo lock : info.getLockedSynchronizers()) {
                dump.append("\t- holds ").append(lock).append('\n');
            }
            dump.append('\n');
        }
        return dump.toString();
    }
}
