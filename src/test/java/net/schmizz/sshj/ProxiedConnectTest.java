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

import com.hierynomus.sshj.test.SshServerExtension;
import net.schmizz.sshj.transport.verification.HostKeyVerifier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import javax.net.SocketFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Issue 991: when connecting through an HTTP proxy, host key verification must use the SSH server's port,
// not the proxy's port.
public class ProxiedConnectTest {

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    private HttpConnectProxy proxy;

    @BeforeEach
    public void startProxy() throws IOException {
        proxy = new HttpConnectProxy();
    }

    @AfterEach
    public void stopProxy() throws IOException {
        proxy.close();
    }

    @Test
    public void shouldVerifyHostKeyWithServerPortWhenConnectingThroughHttpProxy() throws IOException {
        final int serverPort = fixture.getServer().getPort();
        assertNotEquals(serverPort, proxy.getPort());

        final List<Integer> verifiedPorts = Collections.synchronizedList(new ArrayList<Integer>());
        final List<Integer> lookedUpPorts = Collections.synchronizedList(new ArrayList<Integer>());
        final Proxy httpProxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.getPort()));

        SSHClient client = new SSHClient();
        client.setSocketFactory(new ProxySocketFactory(httpProxy));
        client.addHostKeyVerifier(new HostKeyVerifier() {
            @Override
            public boolean verify(String hostname, int port, PublicKey key) {
                verifiedPorts.add(port);
                return true;
            }

            @Override
            public List<String> findExistingAlgorithms(String hostname, int port) {
                lookedUpPorts.add(port);
                return Collections.emptyList();
            }
        });
        try {
            client.connect(fixture.getServer().getHost(), serverPort);

            assertTrue(proxy.getConnectCount() > 0, "connection should go through the proxy");
            assertEquals(serverPort, client.getRemotePort());
            assertEquals(Collections.singletonList(serverPort), verifiedPorts);
            assertEquals(Collections.singletonList(serverPort), lookedUpPorts);
        } finally {
            client.disconnect();
        }
    }

    // A socket handed over already connected keeps reporting its own peer port, as before.
    @Test
    public void shouldKeepSocketPortWhenSocketFactoryReturnsConnectedSocket() throws IOException {
        final int serverPort = fixture.getServer().getPort();
        final int otherPort = serverPort == 22 ? 2222 : 22;

        final List<Integer> verifiedPorts = Collections.synchronizedList(new ArrayList<Integer>());
        SSHClient client = new SSHClient();
        client.setSocketFactory(new PreConnectedSocketFactory(fixture.getServer().getHost(), serverPort));
        client.addHostKeyVerifier(new HostKeyVerifier() {
            @Override
            public boolean verify(String hostname, int port, PublicKey key) {
                verifiedPorts.add(port);
                return true;
            }

            @Override
            public List<String> findExistingAlgorithms(String hostname, int port) {
                return Collections.emptyList();
            }
        });
        try {
            client.connect(fixture.getServer().getHost(), otherPort);

            assertEquals(serverPort, client.getRemotePort());
            assertEquals(Collections.singletonList(serverPort), verifiedPorts);
        } finally {
            client.disconnect();
        }
    }

    private static class PreConnectedSocketFactory extends SocketFactory {
        private final String host;
        private final int port;

        PreConnectedSocketFactory(String host, int port) {
            this.host = host;
            this.port = port;
        }

        @Override
        public Socket createSocket() throws IOException {
            return new Socket(host, port);
        }

        @Override
        public Socket createSocket(String host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) {
            throw new UnsupportedOperationException();
        }
    }

    private static class ProxySocketFactory extends SocketFactory {
        private final Proxy proxy;

        ProxySocketFactory(Proxy proxy) {
            this.proxy = proxy;
        }

        @Override
        public Socket createSocket() {
            return new Socket(proxy);
        }

        @Override
        public Socket createSocket(String host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) {
            throw new UnsupportedOperationException();
        }
    }

    /** Minimal HTTP CONNECT proxy that tunnels one or more connections to the requested target. */
    private static class HttpConnectProxy implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final Thread acceptor;
        private final List<Socket> sockets = Collections.synchronizedList(new ArrayList<Socket>());
        private volatile int connectCount;

        HttpConnectProxy() throws IOException {
            serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            acceptor = new Thread(this::acceptLoop, "http-connect-proxy");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        int getPort() {
            return serverSocket.getLocalPort();
        }

        int getConnectCount() {
            return connectCount;
        }

        private void acceptLoop() {
            while (!serverSocket.isClosed()) {
                try {
                    final Socket client = serverSocket.accept();
                    sockets.add(client);
                    Thread t = new Thread(() -> handle(client), "http-connect-proxy-conn");
                    t.setDaemon(true);
                    t.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket client) {
            try {
                InputStream in = client.getInputStream();
                String requestLine = readLine(in);
                String line;
                do {
                    line = readLine(in);
                } while (line != null && !line.isEmpty());
                String[] parts = requestLine == null ? new String[0] : requestLine.split(" ");
                if (parts.length < 2 || !"CONNECT".equals(parts[0])) {
                    client.close();
                    return;
                }
                int colon = parts[1].lastIndexOf(':');
                String host = parts[1].substring(0, colon);
                int port = Integer.parseInt(parts[1].substring(colon + 1));
                final Socket target = new Socket(host, port);
                sockets.add(target);
                connectCount++;
                client.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                client.getOutputStream().flush();
                Thread pump = new Thread(() -> pipe(target, client), "http-connect-proxy-pump");
                pump.setDaemon(true);
                pump.start();
                pipe(client, target);
            } catch (IOException e) {
                // connection ends
            }
        }

        private static String readLine(InputStream in) throws IOException {
            StringBuilder sb = new StringBuilder();
            int c;
            while ((c = in.read()) != -1) {
                if (c == '\n') {
                    int len = sb.length();
                    if (len > 0 && sb.charAt(len - 1) == '\r') {
                        sb.setLength(len - 1);
                    }
                    return sb.toString();
                }
                sb.append((char) c);
            }
            return sb.length() == 0 ? null : sb.toString();
        }

        private static void pipe(Socket from, Socket to) {
            try {
                InputStream in = from.getInputStream();
                OutputStream out = to.getOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    out.flush();
                }
            } catch (IOException e) {
                // connection ends
            } finally {
                try {
                    to.shutdownOutput();
                } catch (IOException e) {
                    // ignore
                }
            }
        }

        @Override
        public void close() throws IOException {
            serverSocket.close();
            synchronized (sockets) {
                for (Socket s : sockets) {
                    try {
                        s.close();
                    } catch (IOException e) {
                        // ignore
                    }
                }
            }
        }
    }
}
