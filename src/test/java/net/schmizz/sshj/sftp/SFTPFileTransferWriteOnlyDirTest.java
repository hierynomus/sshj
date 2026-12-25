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
package net.schmizz.sshj.sftp;

import com.hierynomus.sshj.test.SshServerExtension;
import com.hierynomus.sshj.test.util.FileUtil;
import net.schmizz.sshj.SSHClient;
import org.apache.sshd.sftp.server.SftpFileSystemAccessor;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.apache.sshd.sftp.server.SftpSubsystemProxy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import java.util.NavigableMap;

import static org.junit.jupiter.api.Assertions.assertTrue;

// Issue 894: some SFTP servers have "drop box" directories that accept uploads but refuse to stat anything in them.
// The upload must not fail just because the pre-upload stat of the target is answered with PERMISSION_DENIED.
public class SFTPFileTransferWriteOnlyDirTest {

    private static final String DROP_BOX = "dropbox";

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension();

    @TempDir
    public File tempFolder;

    private File dropBox;
    private File sourceFile;
    private SFTPFileTransfer xfer;

    @BeforeEach
    public void init() throws IOException {
        dropBox = new File(tempFolder, DROP_BOX);
        assertTrue(dropBox.mkdir());
        sourceFile = new File("src/test/resources/files/test_file_full.txt");

        SftpSubsystemFactory sftp = new SftpSubsystemFactory();
        sftp.setFileSystemAccessor(new SftpFileSystemAccessor() {
            @Override
            public NavigableMap<String, Object> resolveReportedFileAttributes(
                    SftpSubsystemProxy subsystem, Path file, int flags, NavigableMap<String, Object> attrs, LinkOption... options)
                    throws IOException {
                denyInDropBox(file);
                return SftpFileSystemAccessor.super.resolveReportedFileAttributes(subsystem, file, flags, attrs, options);
            }

            @Override
            public Map<String, ?> readFileAttributes(SftpSubsystemProxy subsystem, Path file, String view, LinkOption... options)
                    throws IOException {
                denyInDropBox(file);
                return SftpFileSystemAccessor.super.readFileAttributes(subsystem, file, view, options);
            }

            private void denyInDropBox(Path file) throws AccessDeniedException {
                Path parent = file.getParent();
                if (parent != null && parent.getFileName() != null && DROP_BOX.equals(parent.getFileName().toString())) {
                    throw new AccessDeniedException(file.toString());
                }
            }
        });
        fixture.getServer().setSubsystemFactories(Collections.singletonList(sftp));

        SSHClient client = fixture.setupConnectedDefaultClient();
        client.authPassword("test", "test");
        xfer = client.newSFTPClient().getFileTransfer();
    }

    @Test
    public void shouldReplaceExistingFileInDirectoryThatCannotBeStatted() throws IOException {
        File target = new File(dropBox, "target.txt");
        FileUtil.writeToFile(target, "old content");

        xfer.upload(sourceFile.getAbsolutePath(), target.getAbsolutePath());

        assertTrue(FileUtil.compareFileContents(sourceFile, target));
    }

    @Test
    public void shouldUploadDirectoryContentsToDirectoryThatCannotBeStatted() throws IOException {
        File localDir = new File(tempFolder, "local");
        assertTrue(localDir.mkdir());
        File localFile = new File(localDir, "child.txt");
        FileUtil.writeToFile(localFile, FileUtil.readFromFile(sourceFile));
        File target = new File(dropBox, "child.txt");
        FileUtil.writeToFile(target, "old content");

        xfer.upload(localDir.getAbsolutePath(), dropBox.getAbsolutePath());

        assertTrue(FileUtil.compareFileContents(sourceFile, target));
    }
}
