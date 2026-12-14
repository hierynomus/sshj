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
package net.schmizz.sshj.userauth.method;

import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.Message;
import net.schmizz.sshj.common.SSHPacket;
import net.schmizz.sshj.transport.Transport;
import net.schmizz.sshj.userauth.AuthParams;
import net.schmizz.sshj.userauth.UserAuthException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The number of prompts in a keyboard-interactive request is set by the server. */
public class AuthKeyboardInteractivePromptCountTest {

    private final Transport transport = mock(Transport.class);
    private final AuthParams params = mock(AuthParams.class);
    private final ChallengeResponseProvider provider = mock(ChallengeResponseProvider.class);
    private AuthKeyboardInteractive method;

    @BeforeEach
    public void setUp() {
        when(params.getTransport()).thenReturn(transport);
        when(params.getUsername()).thenReturn("user");
        when(transport.getRemoteHost()).thenReturn("host");
        when(provider.getResponse(anyString(), anyBoolean())).thenReturn("secret".toCharArray());
        method = new AuthKeyboardInteractive(provider);
        method.init(params);
    }

    @ParameterizedTest
    @ValueSource(longs = {0x7fffffffL, 0xffffffffL, 2})
    public void rejectsPromptCountThePacketCannotHold(long count) throws Exception {
        // One prompt follows, whatever the count says.
        final SSHPacket request = infoRequest(count).putString("Password: ").putBoolean(false);

        assertThrows(UserAuthException.class, () -> method.handle(Message.USERAUTH_60, request));
    }

    @Test
    public void answersEveryPrompt() throws Exception {
        final SSHPacket request = infoRequest(2)
                .putString("Password: ").putBoolean(false)
                .putString("Code: ").putBoolean(true);

        method.handle(Message.USERAUTH_60, request);

        final ArgumentCaptor<SSHPacket> sent = ArgumentCaptor.forClass(SSHPacket.class);
        verify(transport).write(sent.capture());
        final SSHPacket response = sent.getValue();
        response.readMessageID();
        assertEquals(2, response.readUInt32AsInt());
        verify(provider, never()).showInstruction();
    }

    @Test
    public void showsInstructionOfRequestWithoutPrompts() throws Exception {
        method.handle(Message.USERAUTH_60, infoRequest(0));

        final InOrder inOrder = inOrder(provider, transport);
        inOrder.verify(provider).init(any(), eq("name"), eq("instruction"));
        inOrder.verify(provider).showInstruction();
        final ArgumentCaptor<SSHPacket> sent = ArgumentCaptor.forClass(SSHPacket.class);
        inOrder.verify(transport).write(sent.capture());
        verify(provider, never()).getResponse(anyString(), anyBoolean());
        final SSHPacket response = sent.getValue();
        response.readMessageID();
        assertEquals(0, response.readUInt32AsInt());
    }

    @Test
    public void abortsWhenShowingInstructionFails() throws Exception {
        doThrow(new UserAuthException("cancelled")).when(provider).showInstruction();

        assertThrows(UserAuthException.class, () -> method.handle(Message.USERAUTH_60, infoRequest(0)));
        verify(transport, never()).write(any());
    }

    /** A USERAUTH_INFO_REQUEST as the method receives it, with its message id already read. */
    private static SSHPacket infoRequest(long count) throws Buffer.BufferException {
        final SSHPacket packet = new SSHPacket(Message.USERAUTH_60)
                .putString("name").putString("instruction").putString("")
                .putUInt32(count);
        packet.readMessageID();
        return packet;
    }
}
