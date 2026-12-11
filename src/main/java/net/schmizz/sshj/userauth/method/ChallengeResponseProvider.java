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

import net.schmizz.sshj.userauth.UserAuthException;
import net.schmizz.sshj.userauth.password.Resource;

import java.util.List;

public interface ChallengeResponseProvider {

    List<String> getSubmethods();

    void init(Resource resource, String name, String instruction);

    char[] getResponse(String prompt, boolean echo);

    boolean shouldRetry();

    /**
     * Called for an information request without prompts (RFC 4256 §3.3), after {@link #init} received the same name
     * and instruction. Implementations should show them to the user, as {@link #getResponse} will not be called for
     * this request. Servers use this for messages the user has to act on, such as a number to enter in an
     * authenticator app; they also send it with both strings empty, which need not be shown.
     * <p>
     * The empty response is sent to the server after this method returns.
     *
     * @param name        the name of the request, possibly empty
     * @param instruction the instruction of the request, possibly empty
     *
     * @throws UserAuthException to abort authentication, e.g. if the user cancels
     */
    default void showInstruction(String name, String instruction)
            throws UserAuthException {
    }

}
