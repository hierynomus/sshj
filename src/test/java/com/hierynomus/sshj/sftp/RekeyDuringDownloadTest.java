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
package com.hierynomus.sshj.sftp;

import com.hierynomus.sshj.test.SshServerExtension;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.sftp.RemoteFile;
import net.schmizz.sshj.sftp.SFTPClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * A key exchange we start while a download reads its channel must not stall the download (#1090).
 */
public class RekeyDuringDownloadTest {
    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    @TempDir
    public File temp;

    @Test
    @Timeout(value = 2, unit = TimeUnit.MINUTES)
    public void downloadCompletesWhileRekeying() throws Exception {
        File file = new File(temp, "big.bin");
        byte[] data = new byte[16 * 1024 * 1024];
        new Random(1090).nextBytes(data);
        Files.write(file.toPath(), data);

        SSHClient ssh = fixture.setupConnectedDefaultClient();
        ssh.authPassword("test", "test");
        // Fail fast instead of after the default 30 s if a key exchange stalls
        ssh.getTransport().setTimeoutMs(5000);

        ExecutorService rekeyer = Executors.newSingleThreadExecutor();
        AtomicBoolean downloading = new AtomicBoolean(true);
        try (SFTPClient sftp = ssh.newSFTPClient(); RemoteFile rf = sftp.open(file.getPath())) {
            Future<?> rekeys = rekeyer.submit(() -> {
                while (downloading.get()) {
                    ssh.rekey();
                    Thread.sleep(5);
                }
                return null;
            });

            ByteArrayOutputStream downloaded = new ByteArrayOutputStream(data.length);
            try (InputStream in = rf.new ReadAheadRemoteFileInputStream(32)) {
                byte[] buf = new byte[32 * 1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    downloaded.write(buf, 0, n);
                }
            } finally {
                downloading.set(false);
            }

            rekeys.get();
            assertArrayEquals(data, downloaded.toByteArray());
        } finally {
            rekeyer.shutdownNow();
        }
    }
}
