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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
<<<<<<< HEAD
=======
=======
import java.util.ArrayList;
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
<<<<<<< HEAD
import java.util.Set;
import java.util.UUID;
=======
<<<<<<< HEAD
import java.util.Set;
import java.util.UUID;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.util.regex.Pattern;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
<<<<<<< HEAD
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API list:
 * register a disposable test user, then log in to obtain a token. Endpoint sampling is left to
 * bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
=======
<<<<<<< HEAD
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API list:
 * register a disposable test user, then log in to obtain a token. Endpoint sampling is left to
 * bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
=======
<<<<<<< HEAD
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API list:
 * register a disposable test user, then log in to obtain a token. Endpoint sampling is left to
 * bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
=======
<<<<<<< HEAD
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API list:
 * register a disposable test user, then log in to obtain a token. Endpoint sampling is left to
 * bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
=======
<<<<<<< HEAD
 * Builds a small deterministic authentication reconnaissance sequence from the extracted API
 * list: register a disposable test user, then log in to obtain a token. Endpoint sampling is left
 * to bounded LLM batches so large APIs do not generate blind unauthenticated traffic.
=======
 * Builds a deterministic, non-attack reconnaissance sequence from the extracted API list: register
 * a disposable test user, log in to obtain a token, then read and create ordinary records so the
 * LLM sees real response bodies instead of guessing them (many specs, e.g. Toggle API, document no
 * response schema at all).
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 *
 * <p>Pure logic, no ZAP dependency. Returns {@code null} when the spec has no login/register pair,
 * in which case the caller falls back to the LLM-generated baseline.
 */
public final class ProbePlanner {

    /** Cache alias holding the bearer token after the login step. */
    public static final String TOKEN_ALIAS = "auth_token";

    /** Alternatives tried in order by the cache ('|' separated paths). */
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final String TOKEN_PATH =
            "token|auth_token|authToken|access_token|accessToken|jwt|id_token";

    private static final Pattern AUTH_PATH =
            Pattern.compile("(?i)/(auth|authenticate|login|signin|sign-in|token|session)s?(/|$)");
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
    private static final String TOKEN_PATH = "token|access_token|accessToken|jwt|id_token";

<<<<<<< HEAD
    private static final Pattern AUTH_PATH =
            Pattern.compile("(?i)/(auth|authenticate|login|signin|sign-in|token|session)s?(/|$)");
=======
    private static final int MAX_STEPS = 24;

    private static final Pattern AUTH_PATH =
            Pattern.compile("(?i)/(auth|authenticate|login|signin|sign-in|token|session)s?(/|$)");
    private static final Pattern PATH_PARAM = Pattern.compile("\\{([^}]+)\\}");
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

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

<<<<<<< HEAD
        JsonNode login = findLogin(apis);
        if (login == null) {
=======
<<<<<<< HEAD
        JsonNode login = findLogin(apis);
        if (login == null) {
=======
<<<<<<< HEAD
        JsonNode login = findLogin(apis);
        if (login == null) {
=======
<<<<<<< HEAD
        JsonNode login = findLogin(apis);
        if (login == null) {
=======
        JsonNode login = null;
<<<<<<< HEAD
        int loginScore = 0;
        for (JsonNode api : apis) {
            int score = loginScore(api);
            if (score > loginScore) {
                login = api;
                loginScore = score;
            }
        }
        // A password field alone is not evidence of a login operation: large specs often have
        // password updates/resets that appear earlier and cannot establish a session.
        if (login == null || loginScore < 3) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        for (JsonNode api : apis) {
            if (isPost(api) && AUTH_PATH.matcher(path(api)).find() && hasPasswordField(api)) {
                login = api;
                break;
            }
        }
        if (login == null) {
            return null;
        }
        JsonNode register = null;
        for (JsonNode api : apis) {
            if (isPost(api)
                    && api != login
                    && !AUTH_PATH.matcher(path(api)).find()
                    && hasPasswordField(api)) {
                if (login.path("path").asText().startsWith(path(api))) {
                    register = api;
                    break;
                }
                if (register == null) {
                    register = api;
                }
            }
        }
        if (register == null) {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            return null;
        }

        Plan plan = new Plan();
        List<HttpRequestSpec> steps = plan.getSequence().getRequests();
        plan.getSequence().setName("recon-auth-and-read");

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Map<String, Object> registerBody = accountBody(register, suffix);
        steps.add(formAware(register, registerBody, base, false, null));
        steps.add(loginRequest(login, base, registerBody, suffix, TOKEN_ALIAS));
        Object user = findIgnoreCase(registerBody, "username");
        if (user == null) {
            user = findIgnoreCase(registerBody, "email"); // APIs that log in by email
        }
<<<<<<< HEAD
=======
=======
        Map<String, Object> registerBody = sampleBody(register, suffix);
        steps.add(request("POST", base + path(register), json(registerBody), false, null, null));
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        steps.add(loginRequest(login, base, registerBody, suffix, TOKEN_ALIAS));
        Object user = findIgnoreCase(registerBody, "username");
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Map<String, Object> loginBody = new LinkedHashMap<>();
        for (JsonNode field : login.path("requestBody").path("fields")) {
            String name = field.path("path").asText();
            // Login takes credentials only (a body with id/profile fields can make it fail).
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
=======
            if (!name.toLowerCase(Locale.ROOT).matches(".*(user|login|pass|mail).*")) {
                continue;
            }
            Object value = findIgnoreCase(registerBody, name);
<<<<<<< HEAD
            loginBody.put(name, value != null ? value : sampleValue(name, field, suffix, true));
        }
        Map<String, String> loginExtract = new LinkedHashMap<>();
=======
            loginBody.put(name, value != null ? value : sampleValue(name, field, suffix));
        }
        Map<String, String> loginExtract = new LinkedHashMap<>();
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        loginExtract.put(tokenAlias, TOKEN_PATH);
        return request("POST", base + path(login), json(loginBody), false, loginExtract, null);
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    static boolean isAuthPath(String path) {
        return AUTH_PATH.matcher(path).find();
    }

    static HttpRequestSpec request(
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        loginExtract.put(TOKEN_ALIAS, TOKEN_PATH);
        steps.add(request("POST", base + path(login), json(loginBody), false, loginExtract, null));
        Object user = findIgnoreCase(registerBody, "username");
        Object pass = findIgnoreCase(registerBody, "password");
        plan.getCredentials().put("test_username", user == null ? "" : user.toString());
        plan.getCredentials().put("test_password", pass == null ? "" : pass.toString());

<<<<<<< HEAD
        // Keep deterministic reconnaissance focused on establishing a session. Blindly
        // sampling unrelated writes here generated dozens of guaranteed 401s on large APIs.
=======
        // Ordinary creates (no path params), so list/detail reads have something to return.
        for (JsonNode api : apis) {
            if (steps.size() >= MAX_STEPS) {
                break;
            }
            if (isPost(api)
                    && api != login
                    && api != register
                    && !PATH_PARAM.matcher(path(api)).find()
                    && api.path("requestBody").path("fields").size() > 0) {
                steps.add(
                        request(
                                "POST",
                                base + path(api),
                                json(sampleBody(api, suffix)),
                                true,
                                null,
                                null));
            }
        }

        // Collection reads; remember the first element id for detail reads.
        Map<String, String> idAliases = new LinkedHashMap<>();
        for (JsonNode api : apis) {
            if (steps.size() >= MAX_STEPS) {
                break;
            }
            String p = path(api);
            if ("GET".equals(method(api)) && !PATH_PARAM.matcher(p).find() && !hasRequired(api)) {
                String alias = "first_" + segment(p) + "_id";
                Map<String, String> extract = new LinkedHashMap<>();
                extract.put(alias, "[0].id");
                idAliases.put(p, alias);
                steps.add(request("GET", base + p, null, true, extract, null));
            }
        }
        for (JsonNode api : apis) {
            if (steps.size() >= MAX_STEPS) {
                break;
            }
            String p = path(api);
            java.util.regex.Matcher m = PATH_PARAM.matcher(p);
            if ("GET".equals(method(api)) && m.find() && !m.find(m.end())) {
                m.reset();
                m.find();
                String collection = p.substring(0, m.start()).replaceAll("/+$", "");
                String alias = idAliases.get(collection);
                if (alias != null && p.equals(collection + "/" + m.group())) {
                    steps.add(
                            request(
                                    "GET",
                                    base + collection + "/{{" + alias + "}}",
                                    null,
                                    true,
                                    null,
                                    null));
                }
            }
        }
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
        return plan;
    }

    // ------------------------------------------------------------------

    private static HttpRequestSpec request(
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static int loginScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(password|credential)s?/(update|reset|change|forgot)\\b.*"))
            return 0;
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // A templated path (e.g. /auth/{provider}/callback) cannot be called as written and is a
        // federated flow, not a username/password login.
        if (path(api).contains("{")) return 0;
        if (identity.matches(".*\\b(login|log-in|signin|sign-in|authenticate|token)\\b.*")) {
            // Prefer the operation whose last path segment is the login itself.
            return path(api).toLowerCase(Locale.ROOT).matches(".*/(login|signin|sign-in|token)/?$")
                    ? 6
                    : 5;
        }
<<<<<<< HEAD
=======
=======
        if (identity.matches(".*\\b(login|log-in|signin|sign-in|authenticate|token)\\b.*"))
            return 5;
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
    private static int loginScore(JsonNode api) {
        if (!isPost(api) || !hasPasswordField(api)) return 0;
        String identity = identity(api);
        if (identity.matches(".*\\b(password|credential)s?/(update|reset|change|forgot)\\b.*")) return 0;
        if (identity.matches(".*\\b(login|log-in|signin|sign-in|authenticate|token)\\b.*")) return 5;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    static boolean hasIdentityField(JsonNode api) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText("").toLowerCase(Locale.ROOT);
            if (name.contains("user") || name.contains("email") || name.contains("mail")) {
<<<<<<< HEAD
=======
=======
    private static boolean hasIdentityField(JsonNode api) {
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText("").toLowerCase(Locale.ROOT);
            if (name.contains("user") || name.contains("email") || name.contains("mail")) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
    private static boolean hasRequired(JsonNode api) {
        for (JsonNode p : api.path("params")) {
            if (p.path("required").asBoolean(false)) {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                return true;
            }
        }
        return false;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static String identity(JsonNode api) {
        return (path(api)
                        + " "
                        + api.path("operationId").asText("")
                        + " "
                        + api.path("summary").asText(""))
                .toLowerCase(Locale.ROOT)
                .replace('_', '-');
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
    private static String identity(JsonNode api) {
        return (path(api) + " " + api.path("operationId").asText("") + " "
                        + api.path("summary").asText(""))
                .toLowerCase(Locale.ROOT).replace('_', '-');
=======
    private static String segment(String path) {
        String[] parts = path.replaceAll("/+$", "").split("/");
        String last =
                parts[parts.length - 1].replaceAll("[^A-Za-z0-9]", "_").toLowerCase(Locale.ROOT);
        return last.isEmpty() ? "root" : last;
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return sampleBody(api, suffix, true);
    }

    /**
     * @param fillArrays {@code true}: array fields get one sample element (some APIs reject an
     *     empty list); {@code false}: they stay empty (others reject any element whose type or
     *     referenced record is unknown). Callers try one, then the other, on a 400.
     */
    static Map<String, Object> sampleBody(JsonNode api, String suffix, boolean fillArrays) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Map<String, Object> body = new LinkedHashMap<>();
        for (JsonNode field : api.path("requestBody").path("fields")) {
            String name = field.path("path").asText();
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.equals("id") || lower.contains("token") || name.contains(".")) {
                continue;
            }
<<<<<<< HEAD
            if (SERVER_MANAGED.matcher(lower).matches()) {
                continue; // timestamps the server sets; a made-up string fails date parsing (400)
            }
=======
<<<<<<< HEAD
            if (SERVER_MANAGED.matcher(lower).matches()) {
                continue; // timestamps the server sets; a made-up string fails date parsing (400)
            }
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            if (name.endsWith("[]")) {
                body.put(name.substring(0, name.length() - 2), new ArrayList<>());
                continue;
            }
<<<<<<< HEAD
            body.put(name, sampleValue(name, field, suffix, fillArrays));
=======
<<<<<<< HEAD
            body.put(name, sampleValue(name, field, suffix, fillArrays));
=======
<<<<<<< HEAD
            body.put(name, sampleValue(name, field, suffix, fillArrays));
=======
            body.put(name, sampleValue(name, field, suffix));
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        }
        return body;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final Pattern SERVER_MANAGED =
            Pattern.compile("(created|updated|deleted|modified)(_?at|_?on|_?by)?|.*_at");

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
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
    private static Object sampleValue(
            String name, JsonNode field, String suffix, boolean fillArrays) {
=======
    private static Object sampleValue(String name, JsonNode field, String suffix) {
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        String lower = name.toLowerCase(Locale.ROOT);
        String type = field.path("type").asText().toLowerCase(Locale.ROOT);
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (lower.contains("pass")) {
            return "LlmScan#" + suffix + "9a";
        }
        if (lower.contains("email")) {
            return "llmscan_" + suffix + "@example.com";
        }
        if (lower.contains("user") || lower.equals("login")) {
            return "llmscan_" + suffix;
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (type.startsWith("integer") || type.startsWith("number")) {
            return 1;
        }
        if (type.startsWith("boolean")) {
            return false;
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
        if (type.startsWith("[") || type.startsWith("array")) {
            List<Object> items = new ArrayList<>();
<<<<<<< HEAD
            if (!fillArrays) {
                return items;
            }
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
            // Element type in "[integer]" / "array<string>" style notation; one harmless item.
            items.add(type.contains("integer") || type.contains("number") ? (Object) 1 : "1");
            return items;
        }
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return "LlmScan" + capitalize(name) + suffix;
    }

    private static String capitalize(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
