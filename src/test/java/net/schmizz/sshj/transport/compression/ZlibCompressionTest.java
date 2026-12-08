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
package net.schmizz.sshj.transport.compression;

import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.transport.TransportException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A packet within the wire limit can inflate to any size, so inflating must stop at the packet limit instead of
 * growing the heap without bound.
 */
public class ZlibCompressionTest {

    @Test
    public void roundTripsPacketUpToTheLimit() throws Exception {
        final byte[] payload = new byte[ZlibCompression.MAX_UNCOMPRESSED_LENGTH];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) (i * 31);
        }

        final Buffer.PlainBuffer inflated = inflate(deflate(payload));

        assertArrayEquals(payload, inflated.getCompactData());
    }

    @Test
    public void rejectsPacketThatInflatesBeyondTheLimit() throws Exception {
        // 64 MiB of zeroes deflates to about 64 KiB, well within the 256 KiB wire limit.
        final Buffer.PlainBuffer bomb = deflate(new byte[64 * 1024 * 1024]);
        assertTrue(bomb.available() < ZlibCompression.MAX_UNCOMPRESSED_LENGTH);

        final Buffer.PlainBuffer to = new Buffer.PlainBuffer();
        final TransportException e = assertThrows(TransportException.class, () -> inflater().uncompress(bomb, to));

        assertEquals(DisconnectReason.COMPRESSION_ERROR, e.getDisconnectReason());
        assertTrue(to.available() <= ZlibCompression.MAX_UNCOMPRESSED_LENGTH, "buffered " + to.available());
    }

    private static Buffer.PlainBuffer deflate(byte[] payload) {
        final ZlibCompression deflater = new ZlibCompression();
        deflater.init(Compression.Mode.DEFLATE);
        final Buffer.PlainBuffer buffer = new Buffer.PlainBuffer().putRawBytes(payload);
        deflater.compress(buffer);
        return buffer;
    }

    private static Buffer.PlainBuffer inflate(Buffer.PlainBuffer compressed) throws TransportException {
        final Buffer.PlainBuffer to = new Buffer.PlainBuffer();
        inflater().uncompress(compressed, to);
        return to;
    }

    private static ZlibCompression inflater() {
        final ZlibCompression inflater = new ZlibCompression();
        inflater.init(Compression.Mode.INFLATE);
        return inflater;
    }
}
