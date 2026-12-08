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
package org.zaproxy.addon.llmscan.parser.model;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Plain data holder for a single HTTP request as described by the LLM's JSON output.
 *
 * <p>Intentionally free of any ZAP dependency so it can be unit tested and reused without pulling
 * in the whole ZAP core / UI classpath.
 */
public final class HttpRequestSpec {

    private static final Pattern PLACEHOLDER =
            Pattern.compile("\\{\\{([a-zA-Z_][a-zA-Z0-9_.-]*)\\}\\}");

    private String method = "GET";
    private String url;
    private Map<String, String> headers = new LinkedHashMap<>();
    private String body;
    private String note;
    private Map<String, String> extract = new LinkedHashMap<>();

    /**
     * Version mới: chuỗi mô tả cách match do LLM sinh ra, ví dụ "Kiểm tra tài khoản test1@gmail.com
     * có trạng thái admin=true". Nằm trong JSON dưới dạng {@code "match": {"matching": "..."}} hoặc
     * {@code "match": "..."}.
     */
    private String matching;

    /** Legacy (0.0.1 cũ): map thủ công field -&gt; expected value. Giữ để tương thích ngược. */
    private Map<String, String> match = new LinkedHashMap<>();

    private Integer matchStatus;
    private Map<String, String> matchHeaders = new LinkedHashMap<>();

    // Chức năng: Trả về giá trị Method.
    public String getMethod() {
        return method;
    }

    // Chức năng: Cập nhật giá trị Method.
    public void setMethod(String method) {
        this.method = method == null ? "GET" : method.toUpperCase();
    }

    // Chức năng: Trả về giá trị Url.
    public String getUrl() {
        return url;
    }

    // Chức năng: Cập nhật giá trị Url.
    public void setUrl(String url) {
        this.url = url;
    }

    public Map<String, String> getHeaders() {
        return headers;
    }

    // Chức năng: Cập nhật giá trị Headers.
    public void setHeaders(Map<String, String> headers) {
        this.headers = headers == null ? new LinkedHashMap<>() : headers;
    }

    // Chức năng: Trả về giá trị Body.
    public String getBody() {
        return body;
    }

    // Chức năng: Cập nhật giá trị Body.
    public void setBody(String body) {
        this.body = body;
    }

    // Chức năng: Trả về giá trị Note.
    public String getNote() {
        return note;
    }

    // Chức năng: Cập nhật giá trị Note.
    public void setNote(String note) {
        this.note = note;
    }

    public Map<String, String> getExtract() {
        return extract;
    }

    // Chức năng: Cập nhật giá trị Extract.
    public void setExtract(Map<String, String> extract) {
        this.extract = extract == null ? new LinkedHashMap<>() : extract;
    }

    public Map<String, String> getMatch() {
        return match;
    }

    // Chức năng: Cập nhật giá trị Match.
    public void setMatch(Map<String, String> match) {
        this.match = match == null ? new LinkedHashMap<>() : match;
    }

    // Chức năng: Trả về giá trị Matching.
    /**
     * Chuỗi mô tả cách xác nhận lỗ hổng (version mới). Ví dụ: "Kiểm tra tài khoản test1@gmail.com
     * có trạng thái admin=true".
     */
    public String getMatching() {
        return matching;
    }

    // Chức năng: Cập nhật giá trị Matching.
    public void setMatching(String matching) {
        this.matching = (matching == null || matching.isBlank()) ? null : matching.trim();
    }

    // Chức năng: Kiểm tra sự tồn tại Matching.
    /** Có chuỗi matching mô tả (flow xác nhận bằng LLM lần 2) hay không. */
    public boolean hasMatching() {
        return matching != null && !matching.isBlank();
    }

    // Chức năng: Trả về giá trị MatchStatus.
    /** Expected HTTP response status code for vulnerability confirmation, or {@code null}. */
    public Integer getMatchStatus() {
        return matchStatus;
    }

    // Chức năng: Cập nhật giá trị MatchStatus.
    public void setMatchStatus(Integer matchStatus) {
        this.matchStatus = matchStatus;
    }

    /**
     * Expected response header name -> value pairs (case-insensitive) for vulnerability
     * confirmation, or empty if not declared.
     */
    public Map<String, String> getMatchHeaders() {
        return matchHeaders;
    }

    // Chức năng: Cập nhật giá trị MatchHeaders.
    public void setMatchHeaders(Map<String, String> matchHeaders) {
        this.matchHeaders = matchHeaders == null ? new LinkedHashMap<>() : matchHeaders;
    }

    // Chức năng: Kiểm tra sự tồn tại MatchCriteria.
    /**
     * Whether this request declares any vulnerability confirmation criterion: version mới là {@code
     * matching} (chuỗi mô tả để LLM verify lần 2); legacy là response body {@code match}, {@code
     * matchStatus} hoặc {@code matchHeaders}.
     *
     * @return {@code true} if at least one criterion is declared
     */
    public boolean hasMatchCriteria() {
        return (matching != null && !matching.isBlank())
                || (match != null && !match.isEmpty())
                || matchStatus != null
                || (matchHeaders != null && !matchHeaders.isEmpty());
    }

    // Chức năng: Kiểm tra trạng thái Valid.
    /**
     * Basic sanity check performed before this spec is trusted / converted into a ZAP HttpMessage.
     * The LLM output is never trusted blindly - every request must pass this before it is allowed
     * anywhere near ZAP's History / Sites Tree.
     *
     * <p>URLs containing {@code {{placeholder}}} are allowed to pass validation since placeholders
     * will be resolved later via {@link #resolvePlaceholders(Map)} before the request is sent.
     */
    public boolean isValid() {
        if (url == null || url.isBlank()) {
            return false;
        }
        if (method == null
                || !method.matches("GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT")) {
            return false;
        }

        // If URL contains placeholders ({{key}}), skip strict URI validation
        // because URI.create() fails on curly braces. Placeholders will be resolved before sending.
        if (containsPlaceholder(url)) {
            // Basic check: must start with http:// or https:// (allowing for leading placeholder)
            String lowerUrl = url.toLowerCase();
            return lowerUrl.startsWith("http://")
                    || lowerUrl.startsWith("https://")
                    || lowerUrl.startsWith("{{");
        }

        try {
            URI uri = URI.create(url);
            return uri.getScheme() != null
                    && (uri.getScheme().equals("http") || uri.getScheme().equals("https"))
                    && uri.getHost() != null
                    && !uri.getHost().isBlank();
        } catch (Exception e) {
            return false;
        }
    }

    // Chức năng: Kiểm tra điều kiện containsPlaceholder.
    private static boolean containsPlaceholder(String input) {
        return input != null && PLACEHOLDER.matcher(input).find();
    }

    // Chức năng: Giải quyết tham chiếu hoặc placeholder trong dữ liệu.
    /**
     * Resolves all {@code {{key}}} placeholders (double curly braces) in this request's URL,
     * headers, body, and matching description using the provided values map. This method mutates
     * the request in-place.
     *
     * @param values a map of key -> resolved value (typically from {@link
     *     org.zaproxy.addon.llmscan.convert.RequestCache})
     */
    public void resolvePlaceholders(Map<String, String> values) {
        if (values == null || values.isEmpty()) {
            return;
        }
        if (url != null) {
            url = resolveString(url, values);
        }
        if (body != null) {
            body = resolveString(body, values);
        }
        for (Map.Entry<String, String> e : headers.entrySet()) {
            e.setValue(resolveString(e.getValue(), values));
        }
        if (matching != null) {
            matching = resolveString(matching, values);
        }
    }

    // Chức năng: Giải quyết tham chiếu hoặc placeholder trong dữ liệu.
    private static String resolveString(String input, Map<String, String> values) {
        Matcher m = PLACEHOLDER.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String key = m.group(1);
            String replacement = values.get(key);
            if (replacement != null) {
                m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // Chức năng: Trả về giá trị UnresolvedPlaceholders.
    /**
     * Returns the list of unresolved placeholder variable names (e.g. {@code {"alice_token"}}) that
     * remain in the URL, headers, or body after resolution. Placeholders that were successfully
     * resolved are not included.
     *
     * @return list of unresolved variable names, empty if all were resolved
     */
    public List<String> getUnresolvedPlaceholders() {
        List<String> unresolved = new ArrayList<>();
        if (url != null) {
            unresolved.addAll(findUnresolved(url));
        }
        if (body != null) {
            unresolved.addAll(findUnresolved(body));
        }
        for (String val : headers.values()) {
            unresolved.addAll(findUnresolved(val));
        }
        return unresolved;
    }

    // Chức năng: Trả về giá trị UnresolvedMatchingPlaceholders.
    /**
     * Returns unresolved placeholders in the verification description, independently of request
     * data.
     */
    public List<String> getUnresolvedMatchingPlaceholders() {
        return findUnresolved(matching);
    }

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    private static List<String> findUnresolved(String input) {
        List<String> result = new ArrayList<>();
        if (input == null) {
            return result;
        }
        Matcher m = PLACEHOLDER.matcher(input);
        while (m.find()) {
            result.add(m.group(1));
        }
        return result;
    }

    // Chức năng: Tạo mô tả dạng văn bản cho dữ liệu hoặc trạng thái.
    @Override
    public String toString() {
        return method + " " + url;
    }
}
