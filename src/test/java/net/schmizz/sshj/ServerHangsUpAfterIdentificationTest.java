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
package net.schmizz.sshj;

import net.schmizz.sshj.transport.TransportException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * A server that sends its identification and hangs up must make {@code connect()} fail with the {@link IOException} it
 * declares, saying why, however the client's reader thread and the key exchange are interleaved.
 */
public class ServerHangsUpAfterIdentificationTest {

    private ServerSocket server;

    @AfterEach
    public void tearDown() throws IOException {
        if (server != null) {
            server.close();
        }
    }

    @Test
    public void transportDiedBeforeKeyExchangeIsReportedAsTransportException() throws Exception {
        startServerThatHangsUpAfterIdentification();
        final SSHClient client = new SSHClient(new DefaultConfig()) {
            @Override
            protected void doKex() throws TransportException {
                // Let the reader thread see the hang-up first, which used to give IllegalStateException: Not connected.
                final long deadline = System.currentTimeMillis() + 10_000;
                while (getTransport().isRunning()) {
                    if (System.currentTimeMillis() > deadline) {
                        fail("The transport did not notice that the server hung up");
                    }
                    Thread.yield();
                }
                super.doKex();
            }
        };

        // Well within the 30 second transport timeout: the failure must be reported, not waited out.
        final TransportException e = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            try {
                return assertThrows(TransportException.class,
                        () -> client.connect(InetAddress.getLoopbackAddress(), server.getLocalPort()));
            } finally {
                client.close();
            }
        });

        assertTrue(String.valueOf(e.getMessage()).contains("EOF"), String.valueOf(e.getMessage()));
    }

    @Test
    public void doKexWithoutConnectingIsAProgrammingError() {
        assertThrows(IllegalStateException.class, () -> new SSHClient(new DefaultConfig()).doKex());
    }

    private void startServerThatHangsUpAfterIdentification() throws IOException {
        server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        final Thread thread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                socket.getOutputStream().write("SSH-2.0-test\r\n".getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
            } catch (IOException ignored) {
                // The test is over.
            }
        }, "hang-up-server");
        thread.setDaemon(true);
        thread.start();
    }
}
