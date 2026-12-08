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
package net.schmizz.sshj.userauth;

import com.hierynomus.sshj.test.SshServerExtension;
import com.hierynomus.sshj.userauth.agent.AgentProxy;
import com.hierynomus.sshj.userauth.agent.AuthAgent;
import com.hierynomus.sshj.userauth.agent.FakeSshAgent;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.userauth.keyprovider.KeyPairWrapper;
import net.schmizz.sshj.userauth.method.AuthMethod;
import net.schmizz.sshj.userauth.method.AuthPublickey;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.server.auth.pubkey.AcceptAllPublickeyAuthenticator;
import org.apache.sshd.server.auth.pubkey.UserAuthPublicKey;
import org.apache.sshd.server.auth.pubkey.UserAuthPublicKeyFactory;
import org.apache.sshd.server.session.ServerSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A server may only report {@code publickey} auth successful once the client has signed with its key. One that
 * answers the unsigned query with success must not leave the client thinking it is authenticated.
 */
public class PublickeySuccessBeforeSignatureTest {

    @RegisterExtension
    public SshServerExtension fixture = new SshServerExtension(false);

    private KeyPair keyPair;

    @BeforeEach
    public void setUp() throws Exception {
        final KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = kpg.generateKeyPair();
        fixture.getServer().setPublickeyAuthenticator(AcceptAllPublickeyAuthenticator.INSTANCE);
    }

    @Test
    public void rejectsSuccessForUnsignedQuery() throws Exception {
        grantSuccessForUnsignedQuery();

        assertRejected(new AuthPublickey(new KeyPairWrapper(keyPair)));
    }

    @Test
    public void rejectsSuccessForUnsignedQueryWithAgentKey() throws Exception {
        grantSuccessForUnsignedQuery();

        try (FakeSshAgent fakeAgent = new FakeSshAgent()
                .addIdentity(keyPair.getPublic(), keyPair.getPrivate(), "agent-key")
                .start()) {
            final AgentProxy agent = new AgentProxy(fakeAgent.connection());

            assertRejected(new AuthAgent(agent, agent.getIdentities().get(0)));
        }
    }

    @Test
    public void acceptsSuccessAfterSignedRequest() throws Exception {
        fixture.start();
        final SSHClient client = fixture.setupConnectedDefaultClient();

        client.auth("jeroen", new AuthPublickey(new KeyPairWrapper(keyPair)));

        assertTrue(client.isAuthenticated());
    }

    private void assertRejected(final AuthMethod method) throws Exception {
        final SSHClient client = fixture.setupConnectedDefaultClient();

        assertThrows(UserAuthException.class, () -> client.auth("jeroen", method));
        assertFalse(client.isAuthenticated());
    }

    /** Replaces the server's publickey method with one that reports success for the unsigned query. */
    private void grantSuccessForUnsignedQuery() throws Exception {
        fixture.getServer().setUserAuthFactories(Collections.singletonList(new UserAuthPublicKeyFactory() {
            @Override
            public UserAuthPublicKey createUserAuth(final ServerSession session) {
                return new UserAuthPublicKey() {
                    @Override
                    public Boolean doAuth(final Buffer buffer, final boolean init) throws Exception {
                        final boolean hasSignature = buffer.array()[buffer.rpos()] != 0;
                        return hasSignature ? super.doAuth(buffer, init) : Boolean.TRUE;
                    }
                };
            }
        }));
        fixture.start();
    }
}
