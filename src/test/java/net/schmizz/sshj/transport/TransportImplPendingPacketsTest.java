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

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Packets written during a key exchange are queued instead of waiting for it, as the writer may hold a lock the
 * transport reader needs to complete it (#1090).
 */
class TransportImplPendingPacketsTest {

    private final TransportImpl transport = new TransportImpl(new DefaultConfig());
    private final KeyExchanger kexer = mock(KeyExchanger.class);
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    @BeforeEach
    void setUp() throws Exception {
        Field kexerField = TransportImpl.class.getDeclaredField("kexer");
        kexerField.setAccessible(true);
        kexerField.set(transport, kexer);
        Field connInfoField = TransportImpl.class.getDeclaredField("connInfo");
        connInfoField.setAccessible(true);
        connInfoField.set(transport, new TransportImpl.ConnInfo("localhost", 22, mock(InputStream.class), out));
    }

    @Test
    void queuesNonKexPacketsDuringKeyExchangeAndSendsThemInOrderOnceDone() throws Exception {
        when(kexer.isKexOngoing()).thenReturn(true);

        SSHPacket data = new SSHPacket(Message.CHANNEL_DATA);
        assertThat(transport.write(data)).isEqualTo(-1);
        // The caller may reuse its packet once write() returns
        data.array()[data.rpos()] = Message.CHANNEL_EOF.toByte();
        transport.write(new SSHPacket(Message.KEXDH_INIT));
        assertThat(transport.write(new SSHPacket(Message.CHANNEL_WINDOW_ADJUST))).isEqualTo(-1);

        assertThat(sentMessages()).containsExactly(Message.KEXDH_INIT);
        verify(kexer, never()).waitForDone();

        when(kexer.isKexOngoing()).thenReturn(false);
        transport.sendPendingPackets();
        transport.write(new SSHPacket(Message.CHANNEL_CLOSE));

        assertThat(sentMessages()).containsExactly(
                Message.KEXDH_INIT, Message.CHANNEL_DATA, Message.CHANNEL_WINDOW_ADJUST, Message.CHANNEL_CLOSE);
    }

    @Test
    void sendingPendingPacketsTwiceSendsThemOnce() throws Exception {
        when(kexer.isKexOngoing()).thenReturn(true);
        transport.write(new SSHPacket(Message.CHANNEL_DATA));

        when(kexer.isKexOngoing()).thenReturn(false);
        transport.sendPendingPackets();
        transport.sendPendingPackets();

        assertThat(sentMessages()).containsExactly(Message.CHANNEL_DATA);
    }

    /** Message IDs of the unencrypted packets written so far. */
    private List<Message> sentMessages() {
        ByteBuffer packets = ByteBuffer.wrap(out.toByteArray());
        List<Message> messages = new ArrayList<>();
        while (packets.hasRemaining()) {
            int packetLength = packets.getInt();
            messages.add(Message.fromByte(packets.get(packets.position() + 1))); // after the padding length
            packets.position(packets.position() + packetLength);
        }
        return messages;
    }
}
