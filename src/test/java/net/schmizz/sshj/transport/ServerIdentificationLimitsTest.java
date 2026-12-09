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
package net.schmizz.sshj.transport;

import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SSHClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Everything a server sends before its identification string arrives before it has proven anything, so the client
 * must bound how much of it it reads.
 */
public class ServerIdentificationLimitsTest {

    /** A server that would send this much without an identification string is cut off long before. */
    private static final int ENDLESS = 64 * 1024 * 1024;

    private ServerSocket server;
    private Thread serverThread;

    @AfterEach
    public void tearDown() throws Exception {
        if (server != null) {
            server.close();
        }
        if (serverThread != null) {
            serverThread.interrupt();
            serverThread.join(5000);
        }
    }

    @Test
    public void rejectsEndlessLineBeforeIdentification() throws Exception {
        final byte[] chunk = new byte[8192];
        Arrays.fill(chunk, (byte) 'a');
        startServer(out -> {
            for (int sent = 0; sent < ENDLESS; sent += chunk.length) {
                out.write(chunk);
            }
        });

        final TransportException e = connectExpectingFailure();

        assertTrue(e.getMessage().contains("longer than"), e.getMessage());
    }

    @Test
    public void rejectsEndlessLinesBeforeIdentification() throws Exception {
        final byte[] line = "not an identification\r\n".getBytes(StandardCharsets.US_ASCII);
        startServer(out -> {
            for (int sent = 0; sent < ENDLESS; sent += line.length) {
                out.write(line);
            }
        });

        final TransportException e = connectExpectingFailure();

        assertTrue(e.getMessage().contains("No identification received"), e.getMessage());
    }

    @Test
    public void acceptsLinesBeforeIdentificationWithinTheLimits() throws Exception {
        final StringBuilder banner = new StringBuilder();
        final char[] longLine = new char[TransportImpl.MAX_PRE_IDENTIFICATION_LINE_LENGTH - 2];
        Arrays.fill(longLine, 'b');
        for (int i = 0; i < TransportImpl.MAX_PRE_IDENTIFICATION_LINES - 2; i++) {
            banner.append("Welcome, line ").append(i).append("\r\n");
        }
        banner.append(longLine).append("\r\n");
        banner.append("SSH-2.0-test\r\n");
        // The server then hangs up: the client gets past the identification and fails on what follows. Depending on
        // when the reader thread sees the hang-up, connect() reports that as a TransportException or as "Not connected".
        startServer(out -> out.write(banner.toString().getBytes(StandardCharsets.US_ASCII)));

        final Exception e = connectExpectingFailure(Exception.class);

        assertFalse(e.getMessage() != null && e.getMessage().contains("identification"), e.getMessage());
    }

    private TransportException connectExpectingFailure() {
        return connectExpectingFailure(TransportException.class);
    }

    private <T extends Exception> T connectExpectingFailure(final Class<T> expected) {
        return assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            final SSHClient client = new SSHClient(new DefaultConfig());
            try {
                return assertThrows(expected,
                        () -> client.connect(InetAddress.getLoopbackAddress(), server.getLocalPort()));
            } finally {
                client.close();
            }
        });
    }

    private interface Script {
        void run(OutputStream out) throws IOException;
    }

    private void startServer(final Script script) throws IOException {
        server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        serverThread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                script.run(socket.getOutputStream());
                socket.getOutputStream().flush();
            } catch (IOException ignored) {
                // The client hung up, which is what most tests expect.
            }
        }, "fake-ssh-server");
        serverThread.setDaemon(true);
        serverThread.start();
    }
}
