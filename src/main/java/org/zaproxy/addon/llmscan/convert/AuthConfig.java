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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Optional authentication the user configures before a scan. Two mutually exclusive ways to obtain
 * a session:
 *
 * <ul>
 *   <li>{@link Mode#HEADER}: one or more headers sent on every request (a static API key, a Bearer
 *       token, or a full {@code Cookie} line the user already has);
 *   <li>{@link Mode#LOGIN}: a {@code curl} login command plus an optional sample response; the
 *       login runs once before the attack, the session is captured from {@code Set-Cookie} (cookie
 *       auth) or the response body (bearer auth), the distinctive request headers of the login are
 *       carried over, and all of it is sent on every request.
 * </ul>
 */
public record AuthConfig(
        Mode mode, Map<String, String> headers, String loginCurl, String sampleResponse) {

    public enum Mode {
        NONE,
        HEADER,
        LOGIN
    }

    public static AuthConfig none() {
        return new AuthConfig(Mode.NONE, Map.of(), "", "");
    }

    public static AuthConfig header(Map<String, String> headers) {
        return new AuthConfig(Mode.HEADER, headers == null ? Map.of() : headers, "", "");
    }

    public static AuthConfig login(String curl, String sampleResponse) {
        return new AuthConfig(
                Mode.LOGIN,
                Map.of(),
                curl == null ? "" : curl.trim(),
                sampleResponse == null ? "" : sampleResponse.trim());
    }

    /**
     * Builds a HEADER config from free text, one {@code Name: Value} per line. Blank lines and
     * lines without a colon are ignored.
     */
    public static AuthConfig fromHeaderText(String headerText) {
        Map<String, String> headers = parseHeaders(headerText);
        return headers.isEmpty() ? none() : header(headers);
    }

    /** Chooses the mode from whatever the user supplied (login takes precedence over headers). */
    public static AuthConfig from(String headerText, String loginCurl, String sampleResponse) {
        if (loginCurl != null && !loginCurl.isBlank()) {
            return login(loginCurl, sampleResponse);
        }
        return fromHeaderText(headerText);
    }

    public boolean isEnabled() {
        return mode != Mode.NONE;
    }

    /** Parses {@code Name: Value} lines into an ordered map. */
    public static Map<String, String> parseHeaders(String headerText) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (headerText == null) {
            return headers;
        }
        for (String raw : headerText.split("\\r?\\n")) {
            String line = raw.strip();
            int colon = line.indexOf(':');
            if (line.isEmpty() || colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).strip();
            String value = line.substring(colon + 1).strip();
            if (!name.isEmpty() && !value.isEmpty()) {
                headers.put(name, value);
            }
        }
        return headers;
    }
}
