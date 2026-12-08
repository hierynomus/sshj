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
package net.schmizz.sshj.xfer.scp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The quoting escape modes must make a POSIX shell, which is what usually runs the remote {@code scp} command line,
 * take the path literally: no commands run, no expansion, and the shell sees exactly the path that was given.
 */
public class ScpCommandLineEscapingTest {

    @TempDir
    Path tempDir;

    @Test
    public void downloadsAndUploadsQuoteByDefault() {
        assertEquals("scp -f 'a b; c'", commandLine(ScpCommandLine.Arg.SOURCE, "a b; c", ScpCommandLine.EscapeMode.SingleQuote));
    }

    @Test
    public void singleQuoteEndsAndReopensTheQuotedWordAroundAQuote() {
        assertEquals("scp -t 'it'\\''s'", commandLine(ScpCommandLine.Arg.SINK, "it's", ScpCommandLine.EscapeMode.SingleQuote));
    }

    @ParameterizedTest
    @EnumSource(value = ScpCommandLine.EscapeMode.class)
    public void pathStartingWithDashIsNotAnOption(final ScpCommandLine.EscapeMode mode) {
        assertTrue(commandLine(ScpCommandLine.Arg.SOURCE, "-oProxyCommand=x", mode).contains("./-oProxyCommand=x"));
    }

    @DisabledOnOs(OS.WINDOWS)
    @ParameterizedTest
    @EnumSource(value = ScpCommandLine.EscapeMode.class, names = {"SingleQuote", "DoubleQuote"})
    public void shellTakesHostilePathsLiterally(final ScpCommandLine.EscapeMode mode) throws Exception {
        final Path marker = tempDir.resolve("injected");
        final String touch = "touch " + marker;
        final String[] paths = {
                "it's",
                "a'; " + touch + "; #",
                "a\"; " + touch + "; #",
                "$(" + touch + ")",
                "`" + touch + "`",
                "${HOME}",
                "*",
                "back\\slash \\\" \\' \\$",
                "two\nlines; " + touch,
        };
        for (String path : paths) {
            assertEquals(path, echoedByShell(mode.escapedPath(path)), mode + " changed " + path);
            assertFalse(Files.exists(marker), mode + " ran a command from " + path);
        }
    }

    private static String commandLine(final ScpCommandLine.Arg arg, final String path, final ScpCommandLine.EscapeMode mode) {
        return ScpCommandLine.with(arg).withPath(path, mode).toCommandLine();
    }

    /** What {@code /bin/sh} makes of {@code word} as a single command argument. */
    private String echoedByShell(final String word) throws Exception {
        final Process process = new ProcessBuilder("/bin/sh", "-c", "printf %s " + word)
                .directory(tempDir.toFile())
                .redirectErrorStream(true)
                .start();
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = process.getInputStream()) {
            final byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        }
        assertTrue(process.waitFor(10, TimeUnit.SECONDS));
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
