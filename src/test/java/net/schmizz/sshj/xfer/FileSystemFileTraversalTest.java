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
package net.schmizz.sshj.xfer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.File;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Names handed to {@link FileSystemFile#getChild} come from the server during a download, so they must not resolve
 * outside the download directory, whichever separator the local file system uses.
 */
public class FileSystemFileTraversalTest {

    private static final File BASE = new File("download");

    @ParameterizedTest
    @ValueSource(strings = {"..\\evil.txt", "..\\..\\evil.txt", "sub\\..\\..\\evil.txt", "..\\sub/evil.txt", "sub/..\\..\\evil.txt"})
    public void rejectsBackslashTraversalOnWindows(String name) {
        assertThrows(IllegalArgumentException.class, () -> FileSystemFile.validateIsChildPath(BASE, name, '\\'));
    }

    @ParameterizedTest
    @ValueSource(strings = {"evil.txt", "sub\\evil.txt", "sub\\..\\evil.txt", ".\\evil.txt", "a..b\\c"})
    public void acceptsBackslashNamesThatStayInsideOnWindows(String name) {
        assertDoesNotThrow(() -> FileSystemFile.validateIsChildPath(BASE, name, '\\'));
    }

    @ParameterizedTest
    @ValueSource(strings = {"../evil.txt", "../../evil.txt", "sub/../../evil.txt"})
    public void rejectsSlashTraversalEverywhere(String name) {
        assertThrows(IllegalArgumentException.class, () -> FileSystemFile.validateIsChildPath(BASE, name, '/'));
        assertThrows(IllegalArgumentException.class, () -> FileSystemFile.validateIsChildPath(BASE, name, '\\'));
    }

    @Test
    public void backslashIsAnOrdinaryCharacterOnPosix() {
        // On a '/' file system "..\evil.txt" is one file name inside the directory, so it must stay allowed.
        assertDoesNotThrow(() -> FileSystemFile.validateIsChildPath(BASE, "..\\evil.txt", '/'));
    }

    @Test
    public void getChildRejectsTraversalWithTheLocalSeparator(@TempDir File dir) {
        final FileSystemFile base = new FileSystemFile(dir);
        final String name = ".." + File.separatorChar + "evil.txt";

        assertThrows(IllegalArgumentException.class, () -> base.getChild(name));
    }

    @Test
    public void getChildResolvesInsideTheDirectory(@TempDir File dir) {
        final FileSystemFile child = new FileSystemFile(dir).getChild("sub/file.txt");

        assertEquals(new File(dir, "sub/file.txt"), child.getFile());
    }
}
