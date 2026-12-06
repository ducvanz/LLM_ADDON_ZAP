/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.zaproxy.addon.llmscan.convert;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.zaproxy.addon.llmscan.ScanControl;
import org.zaproxy.addon.llmscan.parser.CurlParser;
import org.zaproxy.addon.llmscan.parser.ProbePlanner;
import org.zaproxy.addon.llmscan.parser.TokenLocator;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Applies the optional pre-scan {@link AuthConfig} to a {@link BaselineProbe} so protected
 * endpoints can be scanned. Supports the widest range of schemes:
 *
 * <ul>
 *   <li>{@link AuthConfig.Mode#HEADER}: seeds every user-provided header (API key, Bearer token or
 *       a full {@code Cookie} line) on every request;
 *   <li>{@link AuthConfig.Mode#LOGIN}: runs the login {@code curl} once and establishes the session
 *       from whichever the server uses &mdash; {@code Set-Cookie} (cookie auth) and/or a token in
 *       the response body (bearer auth) &mdash; while carrying over the login's own non-standard
 *       headers (e.g. {@code x-request-from}) so every later request is accepted.
 * </ul>
 */
public final class Authenticator {

    /** Standard browser/request headers that must not be replayed as session headers. */
    private static final Pattern DROP_HEADER =
            Pattern.compile(
                    "(?i)accept|accept-language|accept-encoding|connection|content-type"
                            + "|content-length|host|origin|referer|user-agent|cookie|sec-.*");

    private Authenticator() {}

    /** Returns a one-line memo note to add to the shared memo, or an empty string. */
    public static String apply(
            AuthConfig auth,
            BaselineProbe probe,
            int timeoutSeconds,
            Consumer<Map<String, String>> cacheObserver,
            Consumer<String> log,
            ScanControl control) {
        if (auth == null || !auth.isEnabled()) {
            return "";
        }
        if (auth.mode() == AuthConfig.Mode.HEADER) {
            auth.headers().forEach(probe::seedSessionHeader);
            log.accept(
                    "[llmscan] Auth: sending "
                            + auth.headers().size()
                            + " user header(s) on every request; protected endpoints will be"
                            + " scanned.");
            return "AUTH: user-provided header(s) "
                    + auth.headers().keySet()
                    + " sent on every"
                    + " request.";
        }

        HttpRequestSpec login = CurlParser.parse(auth.loginCurl());
        if (login == null || login.getUrl() == null) {
            log.accept(
                    "[llmscan] Auth: could not parse the login curl; continuing unauthenticated.");
            return "";
        }
        String tokenPath = TokenLocator.locate(auth.sampleResponse());
        login.getExtract().put(ProbePlanner.TOKEN_ALIAS, tokenPath);

        RequestSequence sequence = new RequestSequence();
        sequence.setName("auth-login");
        sequence.getRequests().add(login);
        RequestCache cache = new RequestCache(cacheObserver);
        HistoryImporter.runSequence(
                sequence,
                cache,
                null,
                null,
                null,
                timeoutSeconds,
                new ArrayList<>(),
                false,
                null,
                control);

        List<String> established = new ArrayList<>();

        // 1) Cookie-based session (e.g. Flowise): reuse the Set-Cookie values on every request.
        Map<String, String> cookies = cache.getCapturedCookies();
        if (!cookies.isEmpty()) {
            StringBuilder cookie = new StringBuilder();
            cookies.forEach(
                    (name, value) -> {
                        if (cookie.length() > 0) cookie.append("; ");
                        cookie.append(name).append('=').append(value);
                    });
            probe.seedSessionHeader("Cookie", cookie.toString());
            established.add("cookies " + cookies.keySet());
        }

        // 2) Bearer token in the login response body (e.g. VAmPI-style APIs).
        String token = cache.get(ProbePlanner.TOKEN_ALIAS);
        if (token != null && !token.isBlank()) {
            probe.seedAuthToken(token);
            established.add("bearer token at '" + tokenPath + "'");
        }

        // 3) Carry over the login's own non-standard headers (e.g. x-request-from) which the API
        // may also require on ordinary calls.
        List<String> carried = new ArrayList<>();
        for (Map.Entry<String, String> header : login.getHeaders().entrySet()) {
            if (!DROP_HEADER.matcher(header.getKey().strip()).matches()) {
                probe.seedSessionHeader(header.getKey(), header.getValue());
                carried.add(header.getKey());
            }
        }

        if (established.isEmpty() && carried.isEmpty()) {
            log.accept(
                    "[llmscan] Auth: login ran but no session (cookie/token) could be captured;"
                            + " continuing unauthenticated.");
            return "AUTH: login via "
                    + login.getMethod()
                    + " "
                    + login.getUrl()
                    + " ran but no session was captured.";
        }
        log.accept(
                "[llmscan] Auth: logged in via "
                        + login.getMethod()
                        + " "
                        + login.getUrl()
                        + "; established "
                        + established
                        + (carried.isEmpty() ? "" : ", carrying headers " + carried)
                        + " on every request.");
        return "AUTH: logged in via "
                + login.getMethod()
                + " "
                + login.getUrl()
                + "; session = "
                + (established.isEmpty() ? "(none)" : String.join(", ", established))
                + (carried.isEmpty() ? "" : "; carried headers " + carried)
                + ".";
    }
}
