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
package net.schmizz.sshj.xfer.scp;

/**
 * What an SCP download asked for, to check the top-level files and directories the server sends against. The server
 * names them by the last component of the requested path. A {@link ScpCommandLine.EscapeMode#NoEscape} path can hold
 * shell wildcards, which the remote shell expands, so then each name must match that pattern; otherwise exactly one
 * object with that name may come back.
 */
final class RequestedNames {

    private final String lastComponent;
    private final boolean shellSyntax;
    private final boolean pattern;
    private final boolean recursive;
    private final boolean strict;
    private int received;

    RequestedNames(String sourcePath, ScpCommandLine.EscapeMode escapeMode, boolean recursive, boolean strict) {
        String path = sourcePath == null ? "" : sourcePath;
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        this.lastComponent = path.substring(path.lastIndexOf('/') + 1);
        this.shellSyntax = escapeMode == ScpCommandLine.EscapeMode.NoEscape;
        this.pattern = shellSyntax && hasWildcard(lastComponent);
        this.recursive = recursive;
        this.strict = strict;
    }

    void check(String name, boolean directory) throws SCPException {
        if (directory && !recursive) {
            throw new SCPException("Remote SCP command sent directory `" + name + "` for a non-recursive download");
        }
        if (!strict) {
            return;
        }
        if (!pattern && ++received > 1) {
            throw new SCPException("Remote SCP command sent `" + name + "` after the requested `" + lastComponent + "`");
        }
        if (!(pattern ? globMatches(lastComponent, name) : name.equals(unescape(lastComponent)))) {
            throw new SCPException("Remote SCP command sent `" + name + "`, which does not match the requested `"
                    + lastComponent + "`");
        }
    }

    private static boolean hasWildcard(String s) {
        for (int i = 0; i < s.length(); i++) {
            final char c = s.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '*' || c == '?' || c == '[') {
                return true;
            }
        }
        return false;
    }

    /** A NoEscape path may escape characters with a backslash, as in {@code my\ file}; the server sends them bare. */
    private String unescape(String s) {
        if (!shellSyntax) {
            return s;
        }
        final StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            final char c = s.charAt(i);
            sb.append(c == '\\' && i + 1 < s.length() ? s.charAt(++i) : c);
        }
        return sb.toString();
    }

    /**
     * Shell filename matching: {@code *}, {@code ?}, {@code [...]} with ranges and {@code !} or {@code ^} negation, and
     * backslash escapes. As in the shell, a leading {@code .} in the name has to be matched literally.
     */
    static boolean globMatches(String glob, String name) {
        if (name.startsWith(".") && !(glob.startsWith(".") || glob.startsWith("\\."))) {
            return false;
        }
        int g = 0;
        int n = 0;
        int starG = -1;
        int starN = -1;
        while (n < name.length()) {
            if (g < glob.length()) {
                if (glob.charAt(g) == '*') {
                    starG = g++;
                    starN = n;
                    continue;
                }
                final int next = matchOne(glob, g, name.charAt(n));
                if (next >= 0) {
                    g = next;
                    n++;
                    continue;
                }
            }
            if (starG < 0) {
                return false;
            }
            g = starG + 1;
            n = ++starN;
        }
        while (g < glob.length() && glob.charAt(g) == '*') {
            g++;
        }
        return g == glob.length();
    }

    /** Matches {@code c} against the glob token at {@code g}; returns the index after the token, or -1. */
    private static int matchOne(String glob, int g, char c) {
        final char t = glob.charAt(g);
        if (t == '?') {
            return g + 1;
        }
        if (t == '\\' && g + 1 < glob.length()) {
            return glob.charAt(g + 1) == c ? g + 2 : -1;
        }
        if (t == '[') {
            int i = g + 1;
            final boolean negate = i < glob.length() && (glob.charAt(i) == '!' || glob.charAt(i) == '^');
            if (negate) {
                i++;
            }
            boolean matched = false;
            final int first = i;
            while (i < glob.length() && (glob.charAt(i) != ']' || i == first)) {
                final char lo = glob.charAt(i);
                if (i + 2 < glob.length() && glob.charAt(i + 1) == '-' && glob.charAt(i + 2) != ']') {
                    matched |= lo <= c && c <= glob.charAt(i + 2);
                    i += 3;
                } else {
                    matched |= lo == c;
                    i++;
                }
            }
            if (i < glob.length()) { // the closing ']'
                return matched != negate ? i + 1 : -1;
            }
            // No closing ']': the '[' is an ordinary character.
        }
        return t == c ? g + 1 : -1;
    }
}
