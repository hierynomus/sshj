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
package com.hierynomus.sshj.transport;

import com.hierynomus.sshj.test.SshServerExtension;
import com.hierynomus.sshj.test.concurrent.ConcurrentTest;
import com.hierynomus.sshj.test.concurrent.ConcurrentThread;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.common.IOUtils;
import net.schmizz.sshj.connection.channel.direct.Session;
import net.schmizz.sshj.sftp.RemoteFile;
import net.schmizz.sshj.sftp.SFTPClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Transfers data over the channel types sshj offers, while another thread keeps starting key exchanges. Writers
 * waiting for a key exchange while holding a lock the transport reader needs to complete it stall until the timeout
 * (#1090).
 */
public class RekeyWhileTransferringTest {

    private static final int SIZE = 4 * 1024 * 1024;

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    @TempDir
    public File temp;

    private final AtomicBoolean transferring = new AtomicBoolean(true);
    private SSHClient ssh;
    private byte[] data;
    private File file;

    @BeforeEach
    void connect() throws IOException {
        ssh = fixture.setupConnectedDefaultClient();
        ssh.authPassword("test", "test");
        // Fail fast instead of after the default 30 s if a key exchange stalls
        ssh.getTransport().setTimeoutMs(5000);

        data = new byte[SIZE];
        new Random(1090).nextBytes(data);
        file = new File(temp, "data.bin");
        Files.write(file.toPath(), data);
    }

    /**
     * The scenario reported in #1090, as a check that SFTP keeps working while rekeying. One round only, as it is slow;
     * it rarely hits the stall at this size, which {@link #commandOutput} does reliably over the same read path.
     */
    @ConcurrentTest
    void sftpDownload(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> {
            try (SFTPClient sftp = ssh.newSFTPClient(); RemoteFile rf = sftp.open(file.getPath());
                 InputStream in = rf.new ReadAheadRemoteFileInputStream(32)) {
                assertThat(readFully(in)).isEqualTo(data);
            }
        });
    }

    @ConcurrentTest(rounds = 3)
    void sftpUpload(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> {
            File uploaded = new File(temp, "uploaded.bin");
            try (SFTPClient sftp = ssh.newSFTPClient()) {
                sftp.put(file.getPath(), uploaded.getPath());
            }
            assertThat(uploaded).hasBinaryContent(data);
        });
    }

    @ConcurrentTest(rounds = 3)
    void scpDownload(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> {
            File downloaded = new File(temp, "downloaded.bin");
            ssh.newSCPFileTransfer().download(file.getPath(), downloaded.getPath());
            assertThat(downloaded).hasBinaryContent(data);
        });
    }

    @ConcurrentTest(rounds = 3)
    void scpUpload(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> {
            File uploaded = new File(temp, "uploaded.bin");
            ssh.newSCPFileTransfer().upload(file.getPath(), uploaded.getPath());
            assertThat(uploaded).hasBinaryContent(data);
        });
    }

    @ConcurrentTest(rounds = 3)
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "runs cat on the server")
    void commandOutput(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> assertThat(commandOutput("cat " + file.getPath(), false)).isEqualTo(data));
    }

    /** With auto-expand, the transport reader itself sends the window adjusts. */
    @ConcurrentTest(rounds = 3)
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "runs cat on the server")
    void commandOutputWithAutoExpand(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> assertThat(commandOutput("cat " + file.getPath(), true)).isEqualTo(data));
    }

    /** The server closes the channel of each command, which the transport reader answers with our CHANNEL_CLOSE. */
    @ConcurrentTest(rounds = 3)
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "runs echo on the server")
    void shortCommands(ConcurrentThread thread) throws Exception {
        whileRekeying(thread, () -> {
            for (int i = 0; i < 10; i++) {
                assertThat(new String(commandOutput("echo " + i, false), StandardCharsets.UTF_8).trim())
                        .isEqualTo(String.valueOf(i));
            }
        });
    }

    private interface Transfer {
        void run() throws Exception;
    }

    /** Thread 0 runs the transfer, thread 1 starts key exchanges until it is done. */
    private void whileRekeying(ConcurrentThread thread, Transfer transfer) throws Exception {
        if (thread.index() == 0) {
            try {
                transfer.run();
            } finally {
                transferring.set(false);
            }
        } else {
            while (transferring.get()) {
                ssh.rekey();
                Thread.sleep(5);
            }
        }
    }

    private byte[] commandOutput(String command, boolean autoExpand) throws IOException {
        try (Session session = ssh.startSession()) {
            session.setAutoExpand(autoExpand);
            Session.Command cmd = session.exec(command);
            byte[] output = readFully(cmd.getInputStream());
            cmd.join(5, TimeUnit.SECONDS);
            return output;
        }
    }

    private static byte[] readFully(InputStream in) throws IOException {
        return IOUtils.readFully(in).toByteArray();
    }
}
