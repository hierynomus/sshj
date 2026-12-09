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

import net.schmizz.concurrent.Promise;
import net.schmizz.sshj.common.LoggerFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The data length in an {@code SSH_FXP_DATA} reply is set by the server, so a read must check it against what was
 * asked for and what the reply holds.
 */
public class RemoteFileReadLengthTest {

    private static final int ASKED = 8;

    private SFTPEngine engine;

    @BeforeEach
    public void setUp() {
        engine = mock(SFTPEngine.class);
        when(engine.getLoggerFactory()).thenReturn(LoggerFactory.DEFAULT);
        when(engine.getTimeoutMs()).thenReturn(1000);
    }

    @ParameterizedTest
    @ValueSource(longs = {ASKED + 1, 0x7fffffffL, 0xffffffffL})
    public void readRejectsBadDataLength(long declared) throws Exception {
        final RemoteFile file = fileAnswering(declared, new byte[ASKED + 1]);

        assertThrows(SFTPException.class, () -> file.read(0, new byte[64], 0, ASKED));
    }

    @Test
    public void readRejectsDataLengthBeyondTheReply() throws Exception {
        final RemoteFile file = fileAnswering(ASKED, new byte[ASKED - 1]);

        assertThrows(SFTPException.class, () -> file.read(0, new byte[ASKED], 0, ASKED));
    }

    @Test
    public void readCopiesValidReply() throws Exception {
        final byte[] data = {1, 2, 3, 4, 5};
        final RemoteFile file = fileAnswering(data.length, data);
        final byte[] to = new byte[ASKED];

        assertEquals(data.length, file.read(0, to, 0, ASKED));
        assertArrayEquals(data, Arrays.copyOf(to, data.length));
    }

    @ParameterizedTest
    @ValueSource(longs = {ASKED + 1, 0x7fffffffL, 0xffffffffL})
    public void readAheadRejectsBadDataLength(long declared) throws Exception {
        final RemoteFile file = fileAnswering(declared, new byte[ASKED + 1]);
        final InputStream in = file.new ReadAheadRemoteFileInputStream(1, 0, ASKED);

        // Without the check a negative length moved the stream backwards and it looped forever.
        assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> assertThrows(SFTPException.class, () -> in.read(new byte[ASKED], 0, ASKED)));
    }

    @Test
    public void readAheadReadsValidReply() throws Exception {
        final byte[] data = {1, 2, 3};
        final RemoteFile file = fileAnswering(data.length, data);
        final InputStream in = file.new ReadAheadRemoteFileInputStream(1, 0, ASKED);
        final byte[] to = new byte[ASKED];

        assertEquals(data.length, in.read(to, 0, ASKED));
        assertArrayEquals(data, Arrays.copyOf(to, data.length));
    }

    /** A file whose every read is answered with a DATA reply declaring {@code declared} bytes and holding {@code data}. */
    private RemoteFile fileAnswering(final long declared, final byte[] data) {
        return new RemoteFile(engine, "file", new byte[] {1}) {
            @Override
            protected Promise<Response, SFTPException> asyncRead(long fileOffset, int len) throws IOException {
                final SFTPPacket<Response> packet = new SFTPPacket<Response>(PacketType.DATA);
                // Separate calls: the chained put methods would cast this plain packet to Response.
                packet.putUInt32(1); // request id
                packet.putUInt32(declared);
                packet.putRawBytes(data);
                final Promise<Response, SFTPException> promise =
                        new Promise<>("read", SFTPException.chainer, LoggerFactory.DEFAULT);
                promise.deliver(new Response(packet, 3));
                return promise;
            }
        };
    }
}
