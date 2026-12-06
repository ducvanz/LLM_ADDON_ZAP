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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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

        public RequestSequence getSequence() {
            return sequence;
        }

        /** {@code test_username} / {@code test_password} values used for the disposable user. */
        public Map<String, String> getCredentials() {
            return credentials;
        }
    }

    private ProbePlanner() {}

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

        Map<String, Object> registerBody = sampleBody(register, suffix);
        steps.add(request("POST", base + path(register), json(registerBody), false, null, null));
        steps.add(loginRequest(login, base, registerBody, suffix, TOKEN_ALIAS));
        Object user = findIgnoreCase(registerBody, "username");
        Object pass = findIgnoreCase(registerBody, "password");
        plan.getCredentials().put("test_username", user == null ? "" : user.toString());
        plan.getCredentials().put("test_password", pass == null ? "" : pass.toString());

        // Keep deterministic reconnaissance focused on establishing a session. Blindly
        // sampling unrelated writes here generated dozens of guaranteed 401s on large APIs.
        return plan;
    }

    // ------------------------------------------------------------------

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
            if (!name.toLowerCase(Locale.ROOT).matches(".*(user|login|pass|mail).*")) {
                continue;
            }
            Object value = findIgnoreCase(registerBody, name);
            loginBody.put(name, value != null ? value : sampleValue(name, field, suffix, true));
        }
        Map<String, String> loginExtract = new LinkedHashMap<>();
        loginExtract.put(tokenAlias, TOKEN_PATH);
        return request("POST", base + path(login), json(loginBody), false, loginExtract, null);
    }

    static boolean isAuthPath(String path) {
        return AUTH_PATH.matcher(path).find();
    }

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

    private static boolean isPost(JsonNode api) {
        return "POST".equals(method(api));
    }

    private static String method(JsonNode api) {
        return api.path("method").asText().toUpperCase(Locale.ROOT);
    }

    private static String path(JsonNode api) {
        return api.path("path").asText();
    }

    private static boolean hasPasswordField(JsonNode api) {
        for (JsonNode f : api.path("requestBody").path("fields")) {
            if (f.path("path").asText().toLowerCase(Locale.ROOT).contains("pass")) {
                return true;
            }
        }
        return false;
    }

    private static int loginScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(password|credential)s?/(update|reset|change|forgot)\\b.*"))
            return 0;
        if (identity.matches(".*\\b(login|log-in|signin|sign-in|authenticate|token)\\b.*"))
            return 5;
        if (identity.matches(".*\\b(auth|session)\\b.*")) return 3;
        return 0;
    }

    private static int registerScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(register|signup|sign-up|sign up)\\b.*")) return 4;
        if (!AUTH_PATH.matcher(path(api)).find()
                && hasIdentityField(api)
                && identity.matches(".*/(users?|accounts?)(/|\\b).*")) return 2;
        return 0;
    }

    private static boolean hasIdentityField(JsonNode api) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText("").toLowerCase(Locale.ROOT);
            if (name.contains("user") || name.contains("email") || name.contains("mail")) {
                return true;
            }
        }
        return false;
    }

    private static String identity(JsonNode api) {
        return (path(api)
                        + " "
                        + api.path("operationId").asText("")
                        + " "
                        + api.path("summary").asText(""))
                .toLowerCase(Locale.ROOT)
                .replace('_', '-');
    }

    private static String json(Map<String, Object> body) {
        try {
            return new ObjectMapper().writeValueAsString(body);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static Object findIgnoreCase(Map<String, Object> map, String key) {
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (e.getKey().equalsIgnoreCase(key)) {
                return e.getValue();
            }
        }
        return null;
    }

    /** Flat sample body; server-managed fields (id, token) are left out of ordinary requests. */
    static Map<String, Object> sampleBody(JsonNode api, String suffix) {
        return sampleBody(api, suffix, true);
    }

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
            if (name.endsWith("[]")) {
                body.put(name.substring(0, name.length() - 2), new ArrayList<>());
                continue;
            }
            body.put(name, sampleValue(name, field, suffix, fillArrays));
        }
        return body;
    }

    private static Object sampleValue(
            String name, JsonNode field, String suffix, boolean fillArrays) {
        String lower = name.toLowerCase(Locale.ROOT);
        String type = field.path("type").asText().toLowerCase(Locale.ROOT);
        if (lower.contains("pass")) {
            return "LlmScan#" + suffix + "9a";
        }
        if (lower.contains("email")) {
            return "llmscan_" + suffix + "@example.com";
        }
        if (lower.contains("user") || lower.equals("login")) {
            return "llmscan_" + suffix;
        }
        if (type.startsWith("integer") || type.startsWith("number")) {
            return 1;
        }
        if (type.startsWith("boolean")) {
            return false;
        }
        if (type.startsWith("[") || type.startsWith("array")) {
            List<Object> items = new ArrayList<>();
            if (!fillArrays) {
                return items;
            }
            // Element type in "[integer]" / "array<string>" style notation; one harmless item.
            items.add(type.contains("integer") || type.contains("number") ? (Object) 1 : "1");
            return items;
        }
        return "LlmScan" + capitalize(name) + suffix;
    }

    private static String capitalize(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
