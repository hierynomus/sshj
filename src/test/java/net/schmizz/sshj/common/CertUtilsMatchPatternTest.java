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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

public class CertUtilsMatchPatternTest {

    @ParameterizedTest
    @CsvSource({
            "host.example.com, host.example.com, true",
            "host.example.com, other.example.com, false",
            "host.example.com, *, true",
            "'', *, true",
            "'', '', true",
            "host, '', false",
            "'', host, false",
            "host.example.com, *.example.com, true",
            "host.example.com, host.*, true",
            "host.example.com, h*t.*.c*m, true",
            "host.example.com, *example*, true",
            "host.example.com, **.example.com, true",
            "host.example.com, *.example.org, false",
            "host.example.com, *com., false",
            "host.example.com, host?example?com, true",
            "host.example.com, ????.example.com, true",
            "host.example.com, ???.example.com, false",
            "host.example.com, ?, false",
            "abab, *ab, true",
            "aab, *ab, true",
            "abc, *b, false",
            "abcbc, a*bc, true",
            // Regular expression syntax in a pattern is plain text
            "host.example.com, host.example.com\\E, false",
            "a.c, a.c, true",
            "abc, a.c, false",
            "a+c, a+c, true",
            "(a), (a), true",
            "a[b], a[b], true",
    })
    public void matchesLikeOpenSsh(String target, String pattern, boolean expected) {
        org.junit.jupiter.api.Assertions.assertEquals(expected,
                KeyType.CertUtils.matchPattern(target, pattern),
                () -> "'" + target + "' against '" + pattern + "'");
    }

    @Test
    public void manyWildcardsDoNotBlowUp() {
        final StringBuilder pattern = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            pattern.append('*');
        }
        // The literal at the end is not in the target, so every way of spreading the wildcards has to fail.
        pattern.append('x');
        final StringBuilder target = new StringBuilder();
        for (int i = 0; i < 250; i++) {
            target.append('a');
        }

        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertFalse(KeyType.CertUtils.matchPattern(target.toString(), pattern.toString())));
    }

    @Test
    public void interleavedWildcardsDoNotBlowUp() {
        final StringBuilder pattern = new StringBuilder();
        for (int i = 0; i < 5_000; i++) {
            pattern.append("*a");
        }
        pattern.append("*b");
        final StringBuilder target = new StringBuilder();
        for (int i = 0; i < 250; i++) {
            target.append('a');
        }

        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertFalse(KeyType.CertUtils.matchPattern(target.toString(), pattern.toString())));
    }
}
