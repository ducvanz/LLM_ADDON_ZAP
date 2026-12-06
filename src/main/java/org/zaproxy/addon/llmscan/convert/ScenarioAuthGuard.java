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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Keeps a scenario from silently acting with somebody else's credentials.
 *
 * <p>Every scenario starts with the pre-authenticated session (the seeded {@code auth_token} and
 * the session headers obtained from the user's login {@code curl} or typed auth headers), which is
 * added to each request that does not set its own credential header. That is right until the
 * scenario logs in as its own user: from then on, a request without an explicit credential would
 * otherwise still go out as the pre-authenticated user, and if the scenario's own registration or
 * login failed, the scenario would carry on - and could be "confirmed" - with a token that was
 * never its own.
 *
 * <p>So once a scenario performs its own login step, credential headers of the pre-authenticated
 * session are no longer added implicitly (non-credential headers such as {@code x-request-from} are
 * kept); a successful login that set cookies becomes the scenario's own cookie session. If any own
 * login step fails, verification of the rest of the scenario is blocked. Works the same whether the
 * pre-authenticated session came from a login {@code curl} or from user-supplied headers.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class ScenarioAuthGuard {

    private static final Pattern AUTH_PATH =
            Pattern.compile(
                    "(?i)/(login|log-in|signin|sign-in|authenticate|auth|token|session|oauth)s?(/|$)");
    private static final Pattern NOT_LOGIN_PATH =
            Pattern.compile(
                    "(?i).*(register|signup|sign-up|password|logout|refresh|verify|/add|/create).*");
    private static final Pattern REGISTER_PATH =
            Pattern.compile("(?i).*(register|signup|sign-up).*");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> ID_FIELDS = List.of("id", "user_id", "userId", "uid");
    private static final Pattern PASSWORD_FIELD = Pattern.compile("(?i)\"[^\"]*pass[^\"]*\"\\s*:");
    private static final Pattern TOKEN_NAME =
            Pattern.compile("(?i).*(token|jwt|session|access|bearer|auth).*");
    private static final Pattern CREDENTIAL_HEADER =
            Pattern.compile(
                    "(?i)authorization|proxy-authorization|cookie"
                            + "|.*(api[-_]?key|token|auth|session|secret|password|jwt).*");

    private final Map<String, String> sessionHeaders;
    private boolean ownLoginAttempted;
    private boolean ownLoginFailed;
    private String ownCookie;
    private String ownId;
    private final List<String> sentBodies = new ArrayList<>();
    private final List<String> failures = new ArrayList<>();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    /**
     * @param sessionHeaders the pre-authenticated session headers of this scenario's cache
     */
    public ScenarioAuthGuard(Map<String, String> sessionHeaders) {
        this.sessionHeaders =
                sessionHeaders == null ? Map.of() : new LinkedHashMap<>(sessionHeaders);
    }

    // Chức năng: Kiểm tra trạng thái LoginStep.
    /**
     * A request that establishes an identity for this scenario: a POST to an authentication path
     * (not a registration, logout, refresh or password change) that sends a password or extracts a
     * token-like value.
     */
    public static boolean isLoginStep(HttpRequestSpec spec) {
        if (spec == null || !"POST".equalsIgnoreCase(spec.getMethod())) {
            return false;
        }
        String path = pathOf(spec.getUrl());
        if (!AUTH_PATH.matcher(path).find() || NOT_LOGIN_PATH.matcher(path).matches()) {
            return false;
        }
        String body = spec.getBody();
        boolean sendsPassword = body != null && PASSWORD_FIELD.matcher(body).find();
        boolean extractsToken =
                spec.getExtract().entrySet().stream()
                        .anyMatch(
                                e ->
                                        TOKEN_NAME.matcher(e.getKey()).matches()
                                                || TOKEN_NAME.matcher(e.getValue()).matches());
        return sendsPassword || extractsToken;
    }

    // Chức năng: Kiểm tra trạng thái RegistrationStep.
    /** A POST that registers an account: a registration path that sends a password. */
    public static boolean isRegistrationStep(HttpRequestSpec spec) {
        if (spec == null || !"POST".equalsIgnoreCase(spec.getMethod())) {
            return false;
        }
        String body = spec.getBody();
        return REGISTER_PATH.matcher(pathOf(spec.getUrl())).matches()
                && body != null
                && PASSWORD_FIELD.matcher(body).find();
    }

    // Chức năng: Kiểm tra trạng thái AccountCreation.
    /**
     * A POST that sends a password and is not a login: it creates an account, whatever its path.
     */
    static boolean isAccountCreation(HttpRequestSpec spec) {
        if (spec == null || !"POST".equalsIgnoreCase(spec.getMethod()) || isLoginStep(spec)) {
            return false;
        }
        String body = spec.getBody();
        return body != null && PASSWORD_FIELD.matcher(body).find();
    }

    // Chức năng: Xử lý bước credentialAliases trong lớp ScenarioAuthGuard.
    /**
     * Credential-like aliases among those a scenario's cache already holds when it starts (the
     * seeded session, e.g. {@code auth_token}). They are removed when the scenario's own login
     * fails, so an explicit {@code {{auth_token}}} cannot stand in for the failed login either.
     */
    public static Set<String> credentialAliases(Collection<String> aliases) {
        Set<String> result = new LinkedHashSet<>();
        if (aliases != null) {
            for (String alias : aliases) {
                if (alias != null && TOKEN_NAME.matcher(alias).matches()) {
                    result.add(alias);
                }
            }
        }
        return result;
    }

    // Chức năng: Kiểm tra trạng thái CredentialHeader.
    /** Header names that carry a credential (as opposed to e.g. {@code Accept} or a client id). */
    public static boolean isCredentialHeader(String name) {
        return name != null && CREDENTIAL_HEADER.matcher(name.strip()).matches();
    }

    /** Headers to add to the next request when it does not set them itself. */
    public Map<String, String> headersToInject() {
        if (!ownLoginAttempted) {
            return sessionHeaders;
        }
        Map<String, String> headers = new LinkedHashMap<>();
        sessionHeaders.forEach(
                (name, value) -> {
                    if (!isCredentialHeader(name)) {
                        headers.put(name, value);
                    }
                });
        if (!ownLoginFailed && ownCookie != null) {
            headers.put("Cookie", ownCookie);
        }
        return headers;
    }

    /**
     * Headers to add to a request. A registration or login step establishes an identity itself, so
     * it never carries the pre-authenticated session's credentials (otherwise e.g. a signup that
     * the server only allows for an administrator would silently run as that administrator).
     */
    public Map<String, String> headersToInject(HttpRequestSpec spec) {
        if (!isLoginStep(spec) && !isRegistrationStep(spec)) {
            return headersToInject();
        }
        Map<String, String> headers = new LinkedHashMap<>();
        sessionHeaders.forEach(
                (name, value) -> {
                    if (!isCredentialHeader(name)) {
                        headers.put(name, value);
                    }
                });
        return headers;
    }

    // Chức năng: Ghi nhận hoặc nạp dữ liệu cho các bước sau.
    /** Remembers the id the server assigned to this scenario's own account (from its response). */
    public void recordOwnAccountResponse(String responseBody) {
        if (ownId == null) {
            ownId = topLevelId(responseBody);
        }
    }

    // Chức năng: Ghi nhận hoặc nạp dữ liệu cho các bước sau.
    /**
     * Remembers a body this scenario sent, so a value it injected itself is not read as foreign.
     */
    public void recordSentBody(String body) {
        if (body != null && !body.isBlank()) {
            sentBodies.add(body);
        }
    }

    // Chức năng: Xử lý bước identityConflict trong lớp ScenarioAuthGuard.
    /**
     * A reason when the response is clearly about another account than this scenario's own: its
     * top-level {@code id} differs from the id the scenario's own registration/login returned.
     * {@code null} when it cannot be told or the ids agree.
     */
    public String identityConflict(String responseBody) {
        String id = ownId == null ? null : topLevelId(responseBody);
        // An id the scenario itself sent (mass-assignment of "id") may legitimately replace its
        // own.
        if (id != null && !ownId.equals(id) && sentBodies.stream().noneMatch(b -> b.contains(id))) {
            return "the response belongs to account id "
                    + id
                    + ", not to the scenario's own account (id "
                    + ownId
                    + ") - it was served to the shared pre-authenticated session or another user";
        }
        return null;
    }

    // Chức năng: Ghi nhận hoặc nạp dữ liệu cho các bước sau.
    /**
     * Records the outcome of one of this scenario's own login steps.
     *
     * @param status HTTP status of the login response (0 when it was not sent)
     * @param missingAliases aliases the login step declared in {@code extract} but did not capture
     * @param newCookies cookies set by this login response
     * @return a description of the failure, or {@code null} when the login succeeded
     */
    public String recordLogin(
            int status, Collection<String> missingAliases, Map<String, String> newCookies) {
        ownLoginAttempted = true;
        boolean ok2xx = status >= 200 && status < 300;
        boolean gotCookies = newCookies != null && !newCookies.isEmpty();
        boolean gotAliases = missingAliases == null || missingAliases.isEmpty();
        if (ok2xx && (gotAliases || gotCookies)) {
            if (gotCookies) {
                StringBuilder cookie = new StringBuilder();
                newCookies.forEach(
                        (name, value) -> {
                            if (cookie.length() > 0) cookie.append("; ");
                            cookie.append(name).append('=').append(value);
                        });
                ownCookie = cookie.toString();
            }
            return null;
        }
        ownLoginFailed = true;
        String failure =
                "own login failed (HTTP "
                        + status
                        + (gotAliases ? "" : ", not captured: " + missingAliases)
                        + ")";
        failures.add(failure);
        return failure;
    }

    // Chức năng: Kiểm tra sự tồn tại OwnIdentity.
    /** True when this scenario logged in as its own user and that login succeeded. */
    public boolean hasOwnIdentity() {
        return ownLoginAttempted && !ownLoginFailed;
    }

    // Chức năng: Xử lý bước verificationBlocked trong lớp ScenarioAuthGuard.
    /** True once any of this scenario's own login steps failed. */
    public boolean verificationBlocked() {
        return ownLoginFailed;
    }

    // Chức năng: Xử lý bước blockReason trong lớp ScenarioAuthGuard.
    /** Why verification is blocked, for logs and the confirmation report. */
    public String blockReason() {
        return "Scenario's own authentication did not succeed ("
                + String.join("; ", failures)
                + "); the pre-authenticated session was not used in its place, and the result is"
                + " not counted as a confirmation.";
    }

    // Chức năng: Xử lý bước topLevelId trong lớp ScenarioAuthGuard.
    /** The scalar top-level id of a JSON object response, or {@code null}. */
    private static String topLevelId(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode root = MAPPER.readTree(body);
            for (String field : ID_FIELDS) {
                JsonNode id = root.get(field);
                if (id != null && id.isValueNode() && !id.isNull() && !id.asText().isBlank()) {
                    return id.asText();
                }
            }
        } catch (JsonProcessingException | LinkageError e) {
            // not JSON: no id
        }
        return null;
    }

    private static final Pattern IDENTITY_FIELD =
            Pattern.compile("(?i).*(e?mail|user|login|pass).*");

    // Chức năng: Xử lý bước invalidIdentityFlow trong lớp ScenarioAuthGuard.
    /**
     * Why a scenario cannot work as written, or {@code null}: it logs in as an account that none of
     * its earlier registration steps created (made-up credentials, or {@code test_username}-style
     * placeholders that nothing defines), so the login can only be answered 400/401 and every later
     * request would fail for the same reason. Scenarios that never log in are not judged.
     *
     * @param definedAliases aliases the scenario's cache already holds (shared session values)
     */
    public static String invalidIdentityFlow(
            RequestSequence sequence, Collection<String> definedAliases) {
        return invalidIdentityFlow(sequence, definedAliases, false);
    }

    // Chức năng: Xử lý bước invalidIdentityFlow trong lớp ScenarioAuthGuard.
    /**
     * Same as {@link #invalidIdentityFlow(RequestSequence, Collection)}; with {@code
     * accountCreationCounts} (BOLA) a POST that sends a password to a path not named like a
     * registration (e.g. {@code POST /users}) also counts as the step that created the account.
     */
    public static String invalidIdentityFlow(
            RequestSequence sequence,
            Collection<String> definedAliases,
            boolean accountCreationCounts) {
        if (sequence == null) {
            return null;
        }
        List<JsonNode> registrations = new ArrayList<>();
        Set<String> known =
                new LinkedHashSet<>(definedAliases == null ? List.of() : definedAliases);
        for (HttpRequestSpec spec : sequence.getRequests()) {
            if (isLoginStep(spec)) {
                String problem = loginProblem(spec, registrations, known);
                if (problem != null) {
                    return problem;
                }
            } else if (isRegistrationStep(spec)
                    || (accountCreationCounts && isAccountCreation(spec))) {
                JsonNode body = parseObject(spec.getBody());
                if (body != null) {
                    registrations.add(body);
                }
            }
            known.addAll(spec.getExtract().keySet());
        }
        return null;
    }

    // Chức năng: Xử lý bước loginProblem trong lớp ScenarioAuthGuard.
    private static String loginProblem(
            HttpRequestSpec login, List<JsonNode> registrations, Set<String> known) {
        List<String> undefined = new ArrayList<>();
        Matcher placeholders =
                Pattern.compile("\\{\\{\\s*([\\w.-]+)\\s*}}")
                        .matcher(login.getBody() == null ? "" : login.getBody());
        while (placeholders.find()) {
            String alias = placeholders.group(1);
            if (!"run_id".equals(alias) && !known.contains(alias)) {
                undefined.add(alias);
            }
        }
        if (!undefined.isEmpty()) {
            return "login uses values nothing defines: " + undefined;
        }
        JsonNode body = parseObject(login.getBody());
        if (body == null) {
            return null;
        }
        List<String> needed = new ArrayList<>();
        body.properties()
                .forEach(
                        e -> {
                            if (IDENTITY_FIELD.matcher(e.getKey()).matches()
                                    && e.getValue().isTextual()) {
                                needed.add(e.getValue().asText());
                            }
                        });
        if (needed.isEmpty()) {
            return null;
        }
        boolean registered =
                registrations.stream()
                        .anyMatch(reg -> needed.stream().allMatch(v -> contains(reg, v)));
        return registered
                ? null
                : "logs in as an account no earlier step of the scenario registered";
    }

    // Chức năng: Xử lý bước contains trong lớp ScenarioAuthGuard.
    private static boolean contains(JsonNode object, String value) {
        for (JsonNode field : object) {
            if (field.isTextual() && field.asText().equals(value)) {
                return true;
            }
        }
        return false;
    }

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    private static JsonNode parseObject(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode node = MAPPER.readTree(body);
            return node != null && node.isObject() ? node : null;
        } catch (JsonProcessingException | LinkageError e) {
            return null;
        }
    }

    // Chức năng: Xử lý bước pathOf trong lớp ScenarioAuthGuard.
    private static String pathOf(String url) {
        if (url == null) {
            return "";
        }
        try {
            String path = URI.create(url.replaceAll("[{}]", "")).getPath();
            return path == null ? "" : path;
        } catch (IllegalArgumentException e) {
            int query = url.indexOf('?');
            return query < 0 ? url : url.substring(0, query);
        }
    }
}
