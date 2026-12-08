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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API list:
 * register a disposable test user, then log in to obtain a token. Endpoint sampling is left to
 * bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
 *
 * <p>Pure logic, no ZAP dependency. Returns {@code null} when the spec has no login/register pair,
 * in which case the caller falls back to the LLM-generated baseline.
 */
public final class ProbePlanner {

    /** Cache alias holding the bearer token after the login step. */
    public static final String TOKEN_ALIAS = "auth_token";

    /** Alternatives tried in order by the cache ('|' separated paths). */
    private static final String TOKEN_PATH =
            "token|auth_token|authToken|access_token|accessToken|jwt|id_token";

    private static final Pattern AUTH_PATH =
            Pattern.compile("(?i)/(auth|authenticate|login|signin|sign-in|token|session)s?(/|$)");

    /** Result of planning. */
    public static final class Plan {
        private final RequestSequence sequence = new RequestSequence();
        private final Map<String, String> credentials = new LinkedHashMap<>();

        // Chức năng: Trả về giá trị Sequence.
        public RequestSequence getSequence() {
            return sequence;
        }

        /** {@code test_username} / {@code test_password} values used for the disposable user. */
        public Map<String, String> getCredentials() {
            return credentials;
        }
    }

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private ProbePlanner() {}

    // Chức năng: Lập kế hoạch cho bước xử lý tiếp theo.
    public static Plan plan(String extractedApisJson, String baseUrl, String suffix) {
        JsonNode apis;
        try {
            apis = new ObjectMapper().readTree(extractedApisJson);
        } catch (Exception e) {
            return null;
        }
        if (apis == null || !apis.isArray() || baseUrl == null || baseUrl.isBlank()) {
            return null;
        }
        String base = baseUrl.trim().replaceAll("/+$", "");

        JsonNode login = findLogin(apis);
        if (login == null) {
            return null;
        }
        JsonNode register = null;
        int registerScore = 0;
        for (JsonNode api : apis) {
            int score = registerScore(api);
            if (score > registerScore) {
                registerScore = score;
                register = api;
            }
        }
        if (register == null || registerScore < 2) {
            return null;
        }

        Plan plan = new Plan();
        List<HttpRequestSpec> steps = plan.getSequence().getRequests();
        plan.getSequence().setName("recon-auth-and-read");

        Map<String, Object> registerBody = accountBody(register, suffix);
        steps.add(formAware(register, registerBody, base, false, null));
        steps.add(loginRequest(login, base, registerBody, suffix, TOKEN_ALIAS));
        Object user = findIgnoreCase(registerBody, "username");
        if (user == null) {
            user = findIgnoreCase(registerBody, "email"); // APIs that log in by email
        }
        Object pass = findIgnoreCase(registerBody, "password");
        plan.getCredentials().put("test_username", user == null ? "" : user.toString());
        plan.getCredentials().put("test_password", pass == null ? "" : pass.toString());

        // Keep deterministic reconnaissance focused on establishing a session. Blindly
        // sampling unrelated writes here generated dozens of guaranteed 401s on large APIs.
        return plan;
    }

    // ------------------------------------------------------------------

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    /**
     * The login operation, or null. A password field alone is not evidence of a login operation:
     * large specs often have password updates/resets that appear earlier and cannot establish a
     * session.
     */
    static JsonNode findLogin(JsonNode apis) {
        JsonNode login = null;
        int best = 0;
        for (JsonNode api : apis) {
            int score = loginScore(api);
            if (score > best) {
                login = api;
                best = score;
            }
        }
        return best < 3 ? null : login;
    }

    // Chức năng: Xử lý bước loginRequest trong lớp ProbePlanner.
    /** Login request for the credentials in {@code registerBody}, storing the token in an alias. */
    static HttpRequestSpec loginRequest(
            JsonNode login,
            String base,
            Map<String, Object> registerBody,
            String suffix,
            String tokenAlias) {
        Map<String, Object> loginBody = new LinkedHashMap<>();
        for (JsonNode field : login.path("requestBody").path("fields")) {
            String name = field.path("path").asText();
            // Login takes credentials only (a body with id/profile fields can make it fail).
            String n = name.toLowerCase(Locale.ROOT);
            if (!n.matches(".*(user|login|pass|mail).*")
                    || n.matches(".*(totp|otp|mfa|2fa|passcode).*")) {
                continue;
            }
            Object value = findIgnoreCase(registerBody, name);
            loginBody.put(name, value != null ? value : sampleValue(name, field, suffix, true));
        }
        Map<String, String> loginExtract = new LinkedHashMap<>();
        loginExtract.put(tokenAlias, TOKEN_PATH);
        return formAware(login, loginBody, base, false, loginExtract);
    }

    // Chức năng: Xử lý bước formAware trong lớp ProbePlanner.
    /**
     * POST request for {@code api} whose body is encoded the way the spec declares: JSON by
     * default, {@code application/x-www-form-urlencoded} when that is the only media type (e.g.
     * OAuth2 password-form logins, which reject JSON with HTTP 422).
     */
    static HttpRequestSpec formAware(
            JsonNode api,
            Map<String, Object> body,
            String base,
            boolean bearer,
            Map<String, String> extract) {
        String mediaType = api.path("requestBody").path("mediaType").asText("");
        if (!mediaType.toLowerCase(Locale.ROOT).contains("x-www-form-urlencoded")) {
            return request(method(api), base + path(api), json(body), bearer, extract, null);
        }
        HttpRequestSpec spec = request(method(api), base + path(api), null, bearer, extract, null);
        spec.getHeaders().put("Content-Type", "application/x-www-form-urlencoded");
        StringBuilder form = new StringBuilder();
        body.forEach(
                (k, v) -> {
                    if (form.length() > 0) form.append('&');
                    form.append(URLEncoder.encode(k, StandardCharsets.UTF_8))
                            .append('=')
                            .append(
                                    URLEncoder.encode(String.valueOf(v), StandardCharsets.UTF_8)
                                            // keep {{alias}} placeholders resolvable
                                            .replaceAll("%7B%7B(\\w+)%7D%7D", "{{$1}}"));
                });
        spec.setBody(form.toString());
        return spec;
    }

    // Chức năng: Xử lý bước accountBody trong lớp ProbePlanner.
    /**
     * Minimal body for creating an account: the credential/identity fields plus anything the spec
     * marks required. Optional extras (language, avatar, ...) are left out because their accepted
     * values cannot be guessed and a single rejected one fails the whole sign-up.
     */
    static Map<String, Object> accountBody(JsonNode api, String suffix) {
        Map<String, Object> full = sampleBody(api, suffix, true);
        Set<String> required = new HashSet<>();
        for (JsonNode f : api.path("requestBody").path("fields")) {
            if (f.path("required").asBoolean(false)) required.add(f.path("path").asText());
        }
        Map<String, Object> minimal = new LinkedHashMap<>();
        full.forEach(
                (k, v) -> {
                    if (required.contains(k)
                            || k.toLowerCase(Locale.ROOT).matches(".*(user|mail|pass|name).*")) {
                        minimal.put(k, v);
                    }
                });
        return minimal.isEmpty() ? full : minimal;
    }

    // Chức năng: Kiểm tra trạng thái AuthPath.
    static boolean isAuthPath(String path) {
        return AUTH_PATH.matcher(path).find();
    }

    // Chức năng: Tạo request LLM mẫu dùng trong test.
    static HttpRequestSpec request(
            String method,
            String url,
            String body,
            boolean bearer,
            Map<String, String> extract,
            String note) {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod(method);
        spec.setUrl(url);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", "application/json");
        if (body != null) {
            headers.put("Content-Type", "application/json");
        }
        if (bearer) {
            headers.put("Authorization", "Bearer {{" + TOKEN_ALIAS + "}}");
        }
        spec.setHeaders(headers);
        spec.setBody(body);
        spec.setExtract(extract);
        spec.setNote(note);
        return spec;
    }

    // Chức năng: Kiểm tra trạng thái Post.
    private static boolean isPost(JsonNode api) {
        return "POST".equals(method(api));
    }

    // Chức năng: Xử lý bước method trong lớp ProbePlanner.
    private static String method(JsonNode api) {
        return api.path("method").asText().toUpperCase(Locale.ROOT);
    }

    // Chức năng: Xử lý bước path trong lớp ProbePlanner.
    private static String path(JsonNode api) {
        return api.path("path").asText();
    }

    // Chức năng: Kiểm tra sự tồn tại PasswordField.
    private static boolean hasPasswordField(JsonNode api) {
        for (JsonNode f : api.path("requestBody").path("fields")) {
            if (f.path("path").asText().toLowerCase(Locale.ROOT).contains("pass")) {
                return true;
            }
        }
        return false;
    }

    // Chức năng: Chấm điểm operation để nhận diện endpoint đăng nhập phù hợp.
    private static int loginScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(password|credential)s?/(update|reset|change|forgot)\\b.*"))
            return 0;
        // A templated path (e.g. /auth/{provider}/callback) cannot be called as written and is a
        // federated flow, not a username/password login.
        if (path(api).contains("{")) return 0;
        if (identity.matches(".*\\b(login|log-in|signin|sign-in|authenticate|token)\\b.*")) {
            // Prefer the operation whose last path segment is the login itself.
            return path(api).toLowerCase(Locale.ROOT).matches(".*/(login|signin|sign-in|token)/?$")
                    ? 6
                    : 5;
        }
        if (identity.matches(".*\\b(auth|session)\\b.*")) return 3;
        return 0;
    }

    // Chức năng: Chấm điểm operation để nhận diện endpoint đăng ký phù hợp.
    private static int registerScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(register|signup|sign-up|sign up)\\b.*")) return 4;
        if (!AUTH_PATH.matcher(path(api)).find()
                && hasIdentityField(api)
                && identity.matches(".*/(users?|accounts?)(/|\\b).*")) return 2;
        return 0;
    }

    // Chức năng: Kiểm tra sự tồn tại IdentityField.
    static boolean hasIdentityField(JsonNode api) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText("").toLowerCase(Locale.ROOT);
            if (name.contains("user") || name.contains("email") || name.contains("mail")) {
                return true;
            }
        }
        return false;
    }

    // Chức năng: Xử lý bước identity trong lớp ProbePlanner.
    private static String identity(JsonNode api) {
        return (path(api)
                        + " "
                        + api.path("operationId").asText("")
                        + " "
                        + api.path("summary").asText(""))
                .toLowerCase(Locale.ROOT)
                .replace('_', '-');
    }

    // Chức năng: Xử lý bước json trong lớp ProbePlanner.
    private static String json(Map<String, Object> body) {
        try {
            return new ObjectMapper().writeValueAsString(body);
        } catch (Exception e) {
            return "{}";
        }
    }

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    private static Object findIgnoreCase(Map<String, Object> map, String key) {
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (e.getKey().equalsIgnoreCase(key)) {
                return e.getValue();
            }
        }
        return null;
    }

    // Chức năng: Tạo body mẫu theo schema của operation.
    /** Flat sample body; server-managed fields (id, token) are left out of ordinary requests. */
    static Map<String, Object> sampleBody(JsonNode api, String suffix) {
        return sampleBody(api, suffix, true);
    }

    // Chức năng: Tạo body mẫu theo schema của operation.
    /**
     * @param fillArrays {@code true}: array fields get one sample element (some APIs reject an
     *     empty list); {@code false}: they stay empty (others reject any element whose type or
     *     referenced record is unknown). Callers try one, then the other, on a 400.
     */
    static Map<String, Object> sampleBody(JsonNode api, String suffix, boolean fillArrays) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText();
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.equals("id") || lower.contains("token") || name.contains(".")) {
                continue;
            }
            if (SERVER_MANAGED.matcher(lower).matches()) {
                continue; // timestamps the server sets; a made-up string fails date parsing (400)
            }
            if (name.endsWith("[]")) {
                body.put(name.substring(0, name.length() - 2), new ArrayList<>());
                continue;
            }
            body.put(name, sampleValue(name, field, suffix, fillArrays));
        }
        return body;
    }

    private static final Pattern SERVER_MANAGED =
            Pattern.compile("(created|updated|deleted|modified)(_?at|_?on|_?by)?|.*_at");

    // Chức năng: Xử lý bước sampleValue trong lớp ProbePlanner.
    private static Object sampleValue(
            String name, JsonNode field, String suffix, boolean fillArrays) {
        String lower = name.toLowerCase(Locale.ROOT);
        String type = field.path("type").asText().toLowerCase(Locale.ROOT);
        if (type.startsWith("[") || type.startsWith("array")) {
            List<Object> items = new ArrayList<>();
            if (!fillArrays) {
                return items;
            }
            // Element type in "[integer]" / "array<string>" style notation; one harmless item.
            items.add(
                    type.contains("integer") || type.contains("number")
                            ? (Object) 1
                            : type.contains("uuid")
                                    ? UUID.nameUUIDFromBytes(
                                                    (name + suffix)
                                                            .getBytes(StandardCharsets.UTF_8))
                                            .toString()
                                    : "1");
            return items;
        }
        if (type.contains("uuid") || lower.endsWith("uuid")) {
            return UUID.nameUUIDFromBytes((name + suffix).getBytes(StandardCharsets.UTF_8))
                    .toString();
        }
        if (lower.contains("pass")) {
            return "LlmScan#" + suffix + "9a";
        }
        if (lower.contains("email")) {
            return "llmscan_" + suffix + "@example.com";
        }
        if (lower.contains("user") || lower.equals("login")) {
            return "llmscan_" + suffix;
        }
        if (lower.contains("image")
                || lower.contains("avatar")
                || lower.contains("picture")
                || lower.contains("photo")
                || lower.endsWith("url")
                || lower.endsWith("uri")) {
            // A free-form string is often rejected (e.g. HTTP 422 "Invalid profile image URL"),
            // while a plain https URL with a host is accepted wherever a URL is expected.
            return "https://example.com/llmscan-" + suffix + ".png";
        }
        if (lower.contains("color") || lower.contains("colour")) {
            return "#1a2b3c"; // hex-colour validators reject free text
        }
        if (type.contains("date") || lower.endsWith("date") || lower.startsWith("due")) {
            return "2030-01-01T00:00:00Z";
        }
        if (type.startsWith("integer") || type.startsWith("number")) {
            return 1;
        }
        if (type.startsWith("boolean")) {
            return false;
        }
        return "LlmScan" + capitalize(name) + suffix;
    }

    // Chức năng: Xử lý bước capitalize trong lớp ProbePlanner.
    private static String capitalize(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
