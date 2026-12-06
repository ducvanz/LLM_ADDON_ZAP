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
package org.zaproxy.addon.llmscan.parser;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

/**
 * Parses a {@code curl} command (as copied from a browser's "Copy as cURL" or written by hand) into
 * an {@link HttpRequestSpec}. Pure logic with no ZAP dependency so it can be unit tested.
 *
 * <p>Supported flags: {@code -X/--request}, {@code -H/--header}, {@code -d/--data/--data-raw
 * /--data-binary/--data-ascii}, {@code -b/--cookie}, {@code --url}. The URL may also be a bare
 * argument. The method defaults to POST when a body is present, otherwise GET.
 */
public final class CurlParser {

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private CurlParser() {}

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    /** Returns the parsed request, or null when no URL could be found. */
    public static HttpRequestSpec parse(String curl) {
        if (curl == null || curl.isBlank()) {
            return null;
        }
        List<String> tokens = tokenize(stripCmdCarets(curl.strip()));
        if (tokens.isEmpty()) {
            return null;
        }
        HttpRequestSpec spec = new HttpRequestSpec();
        String method = null;
        String url = null;
        StringBuilder body = new StringBuilder();
        List<String> cookies = new ArrayList<>();

        int i = tokens.get(0).equalsIgnoreCase("curl") ? 1 : 0;
        for (; i < tokens.size(); i++) {
            String token = tokens.get(i);
            switch (token) {
                case "-X", "--request" -> {
                    if (i + 1 < tokens.size()) method = tokens.get(++i).toUpperCase(Locale.ROOT);
                }
                case "-H", "--header" -> {
                    if (i + 1 < tokens.size()) addHeader(spec, tokens.get(++i));
                }
                case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii" -> {
                    if (i + 1 < tokens.size()) {
                        if (body.length() > 0) body.append('&');
                        body.append(tokens.get(++i));
                    }
                }
                case "-b", "--cookie" -> {
                    if (i + 1 < tokens.size()) cookies.add(tokens.get(++i));
                }
                case "--url" -> {
                    if (i + 1 < tokens.size()) url = tokens.get(++i);
                }
                default -> {
                    // Unknown flags (e.g. -s, -k, -L, --compressed) are ignored; most take no
                    // value, and skipping a value here would risk dropping the URL.
                    if (!token.startsWith("-") && url == null && looksLikeUrl(token)) {
                        url = token;
                    }
                }
            }
        }
        if (url == null) {
            return null;
        }
        spec.setUrl(url);
        if (!cookies.isEmpty()
                && spec.getHeaders().keySet().stream()
                        .noneMatch(h -> h.equalsIgnoreCase("Cookie"))) {
            spec.getHeaders().put("Cookie", String.join("; ", cookies));
        }
        if (body.length() > 0) {
            spec.setBody(body.toString());
        }
        spec.setMethod(method != null ? method : (body.length() > 0 ? "POST" : "GET"));
        return spec;
    }

    // Chức năng: Thêm dữ liệu được chỉ định vào cấu trúc đang quản lý.
    private static void addHeader(HttpRequestSpec spec, String header) {
        int colon = header.indexOf(':');
        if (colon <= 0) {
            return;
        }
        String name = header.substring(0, colon).strip();
        String value = header.substring(colon + 1).strip();
        if (!name.isEmpty()) {
            spec.getHeaders().put(name, value);
        }
    }

    // Chức năng: Kiểm tra token đầu vào có hình dạng URL hay không.
    private static boolean looksLikeUrl(String token) {
        return token.startsWith("http://") || token.startsWith("https://") || token.startsWith("/");
    }

    // Chức năng: Bỏ dấu caret escape trong lệnh curl trước khi phân tích.
    /**
     * Removes Windows CMD caret escaping from a command copied via "Copy as cURL (cmd)". In cmd a
     * {@code ^} escapes the next character ({@code ^"} is a literal quote, {@code ^^} a caret) and
     * a {@code ^} at end of line continues it. After stripping, the string uses ordinary quoting
     * that {@link #tokenize} understands. POSIX commands (no {@code ^"} sequence) are returned
     * unchanged.
     */
    static String stripCmdCarets(String command) {
        if (!command.contains("^\"")) {
            return command;
        }
        StringBuilder sb = new StringBuilder(command.length());
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (c == '^' && i + 1 < command.length()) {
                char next = command.charAt(i + 1);
                if (next == '\n' || next == '\r') {
                    i++; // line continuation: drop caret and newline
                    while (i + 1 < command.length()
                            && (command.charAt(i + 1) == '\n' || command.charAt(i + 1) == '\r')) {
                        i++;
                    }
                } else {
                    sb.append(next);
                    i++;
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    // Chức năng: Tách lệnh curl thành các token để parser xử lý.
    /** Splits a shell-style command, honouring single/double quotes and backslash continuations. */
    static List<String> tokenize(String command) {
        List<String> tokens = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean has = false;
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (inSingle) {
                if (c == '\'') inSingle = false;
                else current.append(c);
            } else if (inDouble) {
                if (c == '"') {
                    inDouble = false;
                } else if (c == '\\' && i + 1 < command.length()) {
                    char next = command.charAt(i + 1);
                    if (next == '"' || next == '\\' || next == '$' || next == '`') {
                        current.append(next);
                        i++;
                    } else {
                        current.append(c);
                    }
                } else {
                    current.append(c);
                }
            } else {
                if (c == '\'') {
                    inSingle = true;
                    has = true;
                } else if (c == '"') {
                    inDouble = true;
                    has = true;
                } else if (c == '\\' && i + 1 < command.length()) {
                    char next = command.charAt(i + 1);
                    if (next == '\n' || next == '\r') {
                        i++; // line continuation
                    } else {
                        current.append(next);
                        i++;
                        has = true;
                    }
                } else if (Character.isWhitespace(c)) {
                    if (has) {
                        tokens.add(current.toString());
                        current.setLength(0);
                        has = false;
                    }
                } else {
                    current.append(c);
                    has = true;
                }
            }
        }
        if (has) {
            tokens.add(current.toString());
        }
        return tokens;
    }
}
