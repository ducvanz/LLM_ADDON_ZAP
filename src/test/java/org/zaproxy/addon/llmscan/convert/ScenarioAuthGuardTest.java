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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

class ScenarioAuthGuardTest {

    // Chức năng: Tạo request LLM mẫu dùng trong test.
    private static HttpRequestSpec request(
            String method, String url, String body, Map<String, String> extract) {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod(method);
        spec.setUrl(url);
        spec.setBody(body);
        spec.setExtract(new LinkedHashMap<>(extract));
        return spec;
    }

    /** Session obtained from user-typed headers (HEADER mode). */
    private static Map<String, String> headerModeSession() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer seeded-user-token");
        headers.put("x-api-key", "k-123");
        return headers;
    }

    /** Session obtained by running the user's login curl (LOGIN mode, cookie app). */
    private static Map<String, String> loginCurlSession() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Cookie", "token=seeded; refreshToken=r");
        headers.put("x-request-from", "internal");
        return headers;
    }

    // Chức năng: Kiểm tra điều kiện shouldRecogniseLoginStepsButNotRegistrationOrOtherWrites.
    @Test
    void shouldRecogniseLoginStepsButNotRegistrationOrOtherWrites() {
        assertThat(
                        ScenarioAuthGuard.isLoginStep(
                                request(
                                        "POST",
                                        "http://t/users/v1/login",
                                        "{\"username\":\"u\",\"password\":\"p\"}",
                                        Map.of())))
                .isTrue();
        assertThat(
                        ScenarioAuthGuard.isLoginStep(
                                request(
                                        "POST",
                                        "http://t/api/User/auth",
                                        "{\"username\":\"u\",\"password\":\"p\"}",
                                        Map.of("user_token", "token"))))
                .isTrue();
        assertThat(
                        ScenarioAuthGuard.isLoginStep(
                                request(
                                        "POST",
                                        "http://t/api/v1/auth/register",
                                        "{\"username\":\"u\",\"password\":\"p\"}",
                                        Map.of())))
                .isFalse();
        assertThat(
                        ScenarioAuthGuard.isLoginStep(
                                request(
                                        "POST",
                                        "http://t/users",
                                        "{\"username\":\"u\",\"password\":\"p\"}",
                                        Map.of())))
                .isFalse();
        assertThat(
                        ScenarioAuthGuard.isLoginStep(
                                request("GET", "http://t/users/v1/login", null, Map.of())))
                .isFalse();
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldInjectThePreAuthenticatedSessionUntilTheScenarioLogsInItself.
    @Test
    void shouldInjectThePreAuthenticatedSessionUntilTheScenarioLogsInItself() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());

        assertThat(guard.headersToInject()).isEqualTo(headerModeSession());
        assertThat(guard.verificationBlocked()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldStopInjectingTypedCredentialsAndBlockVerificationWhenOwnLoginFails.
    @Test
    void shouldStopInjectingTypedCredentialsAndBlockVerificationWhenOwnLoginFails() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());

        String failure = guard.recordLogin(401, List.of("user_token"), Map.of());

        assertThat(failure).contains("401").contains("user_token");
        // Neither the typed Authorization nor the API key may stand in for the failed login.
        assertThat(guard.headersToInject()).isEmpty();
        assertThat(guard.verificationBlocked()).isTrue();
        assertThat(guard.blockReason()).contains("401");
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldStopInjectingCurlSessionCookieButKeepNonCredentialHeadersWhenOwnLoginFails.
    @Test
    void shouldStopInjectingCurlSessionCookieButKeepNonCredentialHeadersWhenOwnLoginFails() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(loginCurlSession());

        guard.recordLogin(400, List.of(), Map.of());

        assertThat(guard.headersToInject())
                .containsEntry("x-request-from", "internal")
                .doesNotContainKey("Cookie");
        assertThat(guard.verificationBlocked()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldTreatA2xxLoginThatDidNotDeliverItsTokenAsFailed.
    @Test
    void shouldTreatA2xxLoginThatDidNotDeliverItsTokenAsFailed() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());

        guard.recordLogin(200, List.of("user_token"), Map.of());

        assertThat(guard.verificationBlocked()).isTrue();
        assertThat(guard.headersToInject()).doesNotContainKey("Authorization");
    }

    // Chức năng: Kiểm tra điều kiện shouldUseTheScenariosOwnCookiesAfterASuccessfulCookieLogin.
    @Test
    void shouldUseTheScenariosOwnCookiesAfterASuccessfulCookieLogin() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(loginCurlSession());

        String failure =
                guard.recordLogin(200, List.of("auth_token"), Map.of("token", "scenario-user"));

        assertThat(failure).isNull();
        assertThat(guard.verificationBlocked()).isFalse();
        assertThat(guard.headersToInject())
                .containsEntry("Cookie", "token=scenario-user")
                .containsEntry("x-request-from", "internal");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotFallBackToTheSeededTokenAfterASuccessfulBearerLogin.
    @Test
    void shouldNotFallBackToTheSeededTokenAfterASuccessfulBearerLogin() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());

        guard.recordLogin(200, List.of(), Map.of());

        // The scenario now acts as its own user: requests must carry that user's token
        // explicitly ({{alias}}); the pre-authenticated one is not added behind its back.
        assertThat(guard.verificationBlocked()).isFalse();
        assertThat(guard.headersToInject()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldKeepVerificationBlockedIfALaterLoginSucceedsAfterAnEarlierOneFailed.
    @Test
    void shouldKeepVerificationBlockedIfALaterLoginSucceedsAfterAnEarlierOneFailed() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());

        guard.recordLogin(401, List.of("b_token"), Map.of());
        guard.recordLogin(200, List.of(), Map.of());

        assertThat(guard.verificationBlocked()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldPickTheSeededCredentialAliasesToDropWhenOwnLoginFails.
    @Test
    void shouldPickTheSeededCredentialAliasesToDropWhenOwnLoginFails() {
        assertThat(
                        ScenarioAuthGuard.credentialAliases(
                                List.of("auth_token", "test_username", "test_password", "run_id")))
                .containsExactly("auth_token");
    }

    // Chức năng: Kiểm tra điều kiện shouldClassifyCredentialHeaders.
    @Test
    void shouldClassifyCredentialHeaders() {
        assertThat(ScenarioAuthGuard.isCredentialHeader("Authorization")).isTrue();
        assertThat(ScenarioAuthGuard.isCredentialHeader("cookie")).isTrue();
        assertThat(ScenarioAuthGuard.isCredentialHeader("X-API-Key")).isTrue();
        assertThat(ScenarioAuthGuard.isCredentialHeader("x-auth-token")).isTrue();
        assertThat(ScenarioAuthGuard.isCredentialHeader("x-request-from")).isFalse();
        assertThat(ScenarioAuthGuard.isCredentialHeader("Accept")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotInjectCredentialsIntoOwnRegistrationOrLoginSteps.
    @Test
    void shouldNotInjectCredentialsIntoOwnRegistrationOrLoginSteps() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(loginCurlSession());
        HttpRequestSpec signup =
                request("POST", "http://t/api/v1/auths/signup", "{\"password\":\"p\"}", Map.of());
        HttpRequestSpec signin =
                request("POST", "http://t/api/v1/auths/signin", "{\"password\":\"p\"}", Map.of());
        HttpRequestSpec read = request("GET", "http://t/api/v1/users/user/info", null, Map.of());

        assertThat(ScenarioAuthGuard.isRegistrationStep(signup)).isTrue();
        assertThat(guard.headersToInject(signup)).containsOnlyKeys("x-request-from");
        assertThat(guard.headersToInject(signin)).containsOnlyKeys("x-request-from");
        assertThat(guard.headersToInject(read)).isEqualTo(loginCurlSession());
    }

    // Chức năng: Kiểm tra điều kiện shouldFlagAResponseThatBelongsToAnotherAccount.
    @Test
    void shouldFlagAResponseThatBelongsToAnotherAccount() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(loginCurlSession());

        assertThat(guard.identityConflict("{\"id\":\"1\"}")).isNull();
        guard.recordOwnAccountResponse("{\"token\":\"t\",\"id\":\"209289\"}");

        assertThat(guard.identityConflict("{\"role\":\"admin\",\"id\":\"202955\"}"))
                .contains("202955")
                .contains("209289");
        assertThat(guard.identityConflict("{\"id\":\"209289\"}")).isNull();
        assertThat(guard.identityConflict("[{\"id\":\"5\"}]")).isNull();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotFlagAnIdTheScenarioInjectedItself.
    @Test
    void shouldNotFlagAnIdTheScenarioInjectedItself() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(headerModeSession());
        guard.recordOwnAccountResponse("{\"id\":\"uuid-1\"}");
        guard.recordSentBody("{\"id\":\"214247-custom-id\"}");

        assertThat(guard.identityConflict("{\"id\":\"214247-custom-id\"}")).isNull();
        assertThat(guard.identityConflict("{\"id\":\"202955\"}")).contains("202955");
    }

    // Chức năng: Kiểm tra điều kiện shouldTreatAdminUserCreationAsNeitherLoginNorRegistration.
    @Test
    void shouldTreatAdminUserCreationAsNeitherLoginNorRegistration() {
        HttpRequestSpec add =
                request("POST", "http://t/api/v1/auths/add", "{\"password\":\"p\"}", Map.of());

        assertThat(ScenarioAuthGuard.isLoginStep(add)).isFalse();
        assertThat(ScenarioAuthGuard.isRegistrationStep(add)).isFalse();
        assertThat(new ScenarioAuthGuard(headerModeSession()).headersToInject(add))
                .isEqualTo(headerModeSession());
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test sequence.
    private static org.zaproxy.addon.llmscan.parser.model.RequestSequence sequence(
            HttpRequestSpec... steps) {
        org.zaproxy.addon.llmscan.parser.model.RequestSequence sequence =
                new org.zaproxy.addon.llmscan.parser.model.RequestSequence();
        sequence.setRequests(new java.util.ArrayList<>(List.of(steps)));
        return sequence;
    }

    // Chức năng: Kiểm tra điều kiện shouldAcceptALoginForAnAccountTheScenarioRegistered.
    @Test
    void shouldAcceptALoginForAnAccountTheScenarioRegistered() {
        String creds = "{\"email\":\"a{{run_id}}@x.com\",\"password\":\"P{{run_id}}\"}";

        assertThat(
                        ScenarioAuthGuard.invalidIdentityFlow(
                                sequence(
                                        request("POST", "http://t/auths/signup", creds, Map.of()),
                                        request("POST", "http://t/auths/signin", creds, Map.of())),
                                List.of("auth_token")))
                .isNull();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectALoginForAnAccountNobodyRegistered.
    @Test
    void shouldRejectALoginForAnAccountNobodyRegistered() {
        assertThat(
                        ScenarioAuthGuard.invalidIdentityFlow(
                                sequence(
                                        request(
                                                "POST",
                                                "http://t/auths/signin",
                                                "{\"email\":\"made@up.com\",\"password\":\"x\"}",
                                                Map.of())),
                                List.of("auth_token")))
                .contains("no earlier step");
        assertThat(
                        ScenarioAuthGuard.invalidIdentityFlow(
                                sequence(
                                        request(
                                                "POST",
                                                "http://t/auths/signin",
                                                "{\"email\":\"{{test_username}}\",\"password\":\"{{test_password}}\"}",
                                                Map.of())),
                                List.of("auth_token")))
                .contains("test_username");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotJudgeAScenarioThatNeverLogsIn.
    @Test
    void shouldNotJudgeAScenarioThatNeverLogsIn() {
        assertThat(
                        ScenarioAuthGuard.invalidIdentityFlow(
                                sequence(request("GET", "http://t/users", null, Map.of())),
                                List.of("auth_token")))
                .isNull();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // accountCreationOnAnyPathCountsAsRegistrationOnlyWhenRequested.
    @Test
    void accountCreationOnAnyPathCountsAsRegistrationOnlyWhenRequested() {
        String creds = "{\"userName\":\"a{{run_id}}\",\"password\":\"P{{run_id}}\"}";
        org.zaproxy.addon.llmscan.parser.model.RequestSequence flow =
                sequence(
                        request("POST", "http://t/users", creds, Map.of()),
                        request("POST", "http://t/authenticate", creds, Map.of()));

        assertThat(ScenarioAuthGuard.invalidIdentityFlow(flow, List.of("auth_token")))
                .contains("no earlier step");
        assertThat(ScenarioAuthGuard.invalidIdentityFlow(flow, List.of("auth_token"), false))
                .contains("no earlier step");
        assertThat(ScenarioAuthGuard.invalidIdentityFlow(flow, List.of("auth_token"), true))
                .isNull();
    }

    // Chức năng: Kiểm tra điều kiện shouldKnowWhetherTheScenarioHasItsOwnIdentity.
    @Test
    void shouldKnowWhetherTheScenarioHasItsOwnIdentity() {
        ScenarioAuthGuard guard = new ScenarioAuthGuard(Map.of());
        assertThat(guard.hasOwnIdentity()).isFalse();

        guard.recordLogin(200, List.of(), Map.of());
        assertThat(guard.hasOwnIdentity()).isTrue();

        guard.recordLogin(200, List.of("user_token"), Map.of());
        assertThat(guard.hasOwnIdentity()).isFalse();
    }
}
