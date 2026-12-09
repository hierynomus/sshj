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

import net.schmizz.sshj.common.LoggerFactory;
import net.schmizz.sshj.connection.channel.direct.Session;
import net.schmizz.sshj.connection.channel.direct.SessionFactory;
import net.schmizz.sshj.xfer.FileSystemFile;
import net.schmizz.sshj.xfer.LoggingTransferListener;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A malicious SCP server answers a download with records of its own choosing. The client must only write what was
 * requested, and only below the target.
 */
public class SCPDownloadNamesTest {

    @TempDir
    Path target;

    private String serverSends;

    @BeforeEach
    public void setUp() {
        serverSends = "";
    }

    @Test
    public void writesRequestedFile() throws Exception {
        file("name.txt");

        download("/remote/name.txt", ScpCommandLine.EscapeMode.SingleQuote);

        assertTrue(Files.exists(target.resolve("name.txt")));
    }

    @Test
    public void rejectsFileThatWasNotRequested() throws Exception {
        file(".bash_aliases");

        assertRejected("/remote/name.txt", ScpCommandLine.EscapeMode.SingleQuote);
        assertFalse(Files.exists(target.resolve(".bash_aliases")));
    }

    @Test
    public void rejectsFileAfterTheRequestedOne() throws Exception {
        file("name.txt");
        file(".bashrc");

        assertRejected("/remote/name.txt", ScpCommandLine.EscapeMode.SingleQuote);
        assertFalse(Files.exists(target.resolve(".bashrc")));
    }

    @Test
    public void rejectsDirectoryForNonRecursiveDownload() throws Exception {
        serverSends += "D0755 0 name\nE\n";

        final SCPDownloadClient client = client();
        client.setRecursiveMode(false);

        assertThrows(SCPException.class, () -> client.copy("/remote/name", new FileSystemFile(target.toFile())));
    }

    @DisabledOnOs(OS.WINDOWS)
    @Test
    public void rejectsDotDirectoryEvenWithoutStrictChecking() throws Exception {
        final Set<PosixFilePermission> before = Files.getPosixFilePermissions(target);
        serverSends += "D0777 0 .\nE\n";

        final SCPDownloadClient client = client();
        client.setStrictFilenameChecking(false);

        assertThrows(SCPException.class, () -> client.copy("/remote/dir", new FileSystemFile(target.toFile())));
        assertEquals(before, Files.getPosixFilePermissions(target));
    }

    @Test
    public void rejectsNamesThatLeaveTheDirectory() throws Exception {
        for (String name : new String[]{"..", "../escaped", "sub/file"}) {
            serverSends = "D0755 0 dir\n";
            file(name);
            serverSends += "E\n";

            assertRejected("/remote/dir", ScpCommandLine.EscapeMode.SingleQuote);
        }
        assertFalse(Files.exists(target.resolve("escaped")));
        assertFalse(Files.exists(target.getParent().resolve("escaped")));
    }

    @Test
    public void writesEverythingInsideARequestedDirectory() throws Exception {
        serverSends += "D0755 0 dir\n";
        file(".ssh");
        serverSends += "E\n";

        download("/remote/dir/", ScpCommandLine.EscapeMode.SingleQuote);

        assertTrue(Files.exists(target.resolve("dir").resolve(".ssh")));
    }

    @Test
    public void matchesWildcardsOfAnUnescapedPath() throws Exception {
        file("a.gz");
        file("b.gz");

        download("/logs/*.gz", ScpCommandLine.EscapeMode.NoEscape);

        assertTrue(Files.exists(target.resolve("a.gz")));
        assertTrue(Files.exists(target.resolve("b.gz")));
    }

    @Test
    public void rejectsNamesOutsideTheWildcard() throws Exception {
        file("a.gz");
        file("x.txt");

        assertRejected("/logs/*.gz", ScpCommandLine.EscapeMode.NoEscape);
        assertFalse(Files.exists(target.resolve("x.txt")));
    }

    @Test
    public void wildcardDoesNotMatchHiddenNames() throws Exception {
        file(".ssh");

        assertRejected("/home/*", ScpCommandLine.EscapeMode.NoEscape);
    }

    @Test
    public void wildcardIsLiteralWhenThePathIsQuoted() throws Exception {
        file("a.gz");

        assertRejected("/logs/*.gz", ScpCommandLine.EscapeMode.SingleQuote);
    }

    @Test
    public void acceptsBackslashEscapedNameOfAnUnescapedPath() throws Exception {
        file("my file.txt");

        download("/remote/my\\ file.txt", ScpCommandLine.EscapeMode.NoEscape);

        assertTrue(Files.exists(target.resolve("my file.txt")));
    }

    @Test
    public void acceptsOtherNameWithoutStrictChecking() throws Exception {
        file("name.txt");

        final SCPDownloadClient client = client();
        client.setStrictFilenameChecking(false);
        client.copy("~", new FileSystemFile(target.toFile()), ScpCommandLine.EscapeMode.NoEscape);

        assertTrue(Files.exists(target.resolve("name.txt")));
    }

    @Test
    public void globMatching() {
        assertTrue(RequestedNames.globMatches("*.gz", "a.gz"));
        assertTrue(RequestedNames.globMatches("a?c", "abc"));
        assertTrue(RequestedNames.globMatches("[a-c]x", "bx"));
        assertFalse(RequestedNames.globMatches("[!a-c]x", "bx"));
        assertTrue(RequestedNames.globMatches("[]]", "]"));
        assertTrue(RequestedNames.globMatches("\\*", "*"));
        assertFalse(RequestedNames.globMatches("\\*", "a"));
        assertTrue(RequestedNames.globMatches(".*", ".ssh"));
        assertFalse(RequestedNames.globMatches("*", ".ssh"));
        assertFalse(RequestedNames.globMatches("*.gz", "a.gz.txt"));
        assertTrue(RequestedNames.globMatches("[x", "[x"));
    }

    /** A file record with five bytes of content, followed by the server's "transfer done" status. */
    private void file(String name) {
        serverSends += "C0644 5 " + name + "\nhello\0";
    }

    private void download(String path, ScpCommandLine.EscapeMode mode) throws Exception {
        client().copy(path, new FileSystemFile(target.toFile()), mode);
    }

    private void assertRejected(String path, ScpCommandLine.EscapeMode mode) {
        assertThrows(SCPException.class, () -> download(path, mode));
    }

    private SCPDownloadClient client() throws Exception {
        final Session.Command command = mock(Session.Command.class);
        when(command.getInputStream()).thenReturn(new ByteArrayInputStream(serverSends.getBytes(StandardCharsets.UTF_8)));
        when(command.getOutputStream()).thenReturn(new ByteArrayOutputStream());
        when(command.getErrorStream()).thenReturn(new ByteArrayInputStream(new byte[0]));
        when(command.getRemoteCharset()).thenReturn(StandardCharsets.UTF_8);
        when(command.getLocalMaxPacketSize()).thenReturn(32768);
        final Session session = mock(Session.class);
        when(session.exec(anyString())).thenReturn(command);
        final SessionFactory sessions = mock(SessionFactory.class);
        when(sessions.startSession()).thenReturn(session);
        return new SCPDownloadClient(new SCPEngine(sessions, new LoggingTransferListener(LoggerFactory.DEFAULT), LoggerFactory.DEFAULT));
    }
}
