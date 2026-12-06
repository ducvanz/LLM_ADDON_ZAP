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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

class ProbePlannerTest {

    private static String toggle() throws IOException {
        try (var in = ProbePlannerTest.class.getResourceAsStream("toggle-apis.json")) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
<<<<<<< HEAD
    void shouldRegisterThenLoginWithoutSamplingUnrelatedOperations() throws Exception {
=======
<<<<<<< HEAD
    void shouldRegisterThenLoginWithoutSamplingUnrelatedOperations() throws Exception {
=======
<<<<<<< HEAD
    void shouldRegisterThenLoginWithoutSamplingUnrelatedOperations() throws Exception {
=======
<<<<<<< HEAD
    void shouldRegisterThenLoginWithoutSamplingUnrelatedOperations() throws Exception {
=======
<<<<<<< HEAD
    void shouldRegisterThenLoginWithoutSamplingUnrelatedOperations() throws Exception {
=======
    void shouldRegisterThenLoginThenReadWithBearer() throws Exception {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        ProbePlanner.Plan plan = ProbePlanner.plan(toggle(), "http://localhost:5000/", "123456");

        List<HttpRequestSpec> steps = plan.getSequence().getRequests();
        assertThat(steps.get(0).toString()).isEqualTo("POST http://localhost:5000/api/User");
        assertThat(steps.get(0).getBody())
                .contains("\"username\":\"llmscan_123456\"")
                .doesNotContain("\"id\"")
                .doesNotContain("token");
        assertThat(steps.get(1).toString()).isEqualTo("POST http://localhost:5000/api/User/auth");
        assertThat(steps.get(1).getBody())
                .contains("llmscan_123456")
                .contains("\"password\":\"LlmScan#1234569a\"")
                .doesNotContain("firstName");
        assertThat(steps.get(1).getExtract().get("auth_token")).startsWith("token|");
        assertThat(plan.getCredentials()).containsEntry("test_username", "llmscan_123456");
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        assertThat(steps).hasSize(2);
    }

    @Test
    void doesNotBlindlyProbeCollectionsBeforeTheLlmHasAnAuthenticatedSession() throws Exception {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        assertThat(steps.get(2).getHeaders())
                .containsEntry("Authorization", "Bearer {{auth_token}}");
    }

    @Test
    void shouldReadCollectionsThenDetailsUsingFirstId() throws Exception {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        ProbePlanner.Plan plan = ProbePlanner.plan(toggle(), "http://h", "1");

        List<String> urls =
                plan.getSequence().getRequests().stream().map(HttpRequestSpec::toString).toList();
<<<<<<< HEAD
        assertThat(urls).containsExactly("POST http://h/api/User", "POST http://h/api/User/auth");
=======
<<<<<<< HEAD
        assertThat(urls).containsExactly("POST http://h/api/User", "POST http://h/api/User/auth");
=======
<<<<<<< HEAD
        assertThat(urls).containsExactly("POST http://h/api/User", "POST http://h/api/User/auth");
=======
<<<<<<< HEAD
        assertThat(urls).containsExactly("POST http://h/api/User", "POST http://h/api/User/auth");
=======
        assertThat(urls)
<<<<<<< HEAD
                .containsExactly(
                        "POST http://h/api/User", "POST http://h/api/User/auth");
=======
                .contains(
                        "GET http://h/api/Service",
                        "GET http://h/api/Service/{{first_service_id}}");
        assertThat(urls.indexOf("GET http://h/api/Service"))
                .isLessThan(urls.indexOf("GET http://h/api/Service/{{first_service_id}}"));
        assertThat(urls).noneMatch(u -> u.startsWith("DELETE") || u.startsWith("PUT"));
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    @Test
    void shouldReturnNullWithoutLoginEndpoint() {
        assertThat(ProbePlanner.plan("[{\"method\":\"GET\",\"path\":\"/x\"}]", "http://h", "1"))
                .isNull();
    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    @Test
    void shouldLeaveArraysEmptyWhenAskedAndFillThemOtherwise() throws Exception {
        var api =
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .readTree(
                                "{\"method\":\"POST\",\"path\":\"/u\",\"requestBody\":{\"fields\":["
                                        + "{\"path\":\"userName\",\"type\":\"string\"},"
                                        + "{\"path\":\"items\",\"type\":\"[string]\"}]}}");

        assertThat(ProbePlanner.sampleBody(api, "1", false).get("items"))
                .isEqualTo(java.util.List.of());
        assertThat((java.util.List<?>) ProbePlanner.sampleBody(api, "1", true).get("items"))
                .hasSize(1);
    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    @Test
    void shouldSendFormBodyWhenSpecDeclaresFormLogin() throws IOException {
        String apis =
                "[{\"method\":\"POST\",\"path\":\"/login\",\"requestBody\":{\"mediaType\":"
                        + "\"application/x-www-form-urlencoded\",\"fields\":[{\"path\":\"username\","
                        + "\"type\":\"string\"},{\"path\":\"password\",\"type\":\"string\"}]}},"
                        + "{\"method\":\"POST\",\"path\":\"/users\",\"requestBody\":{\"fields\":["
                        + "{\"path\":\"username\",\"type\":\"string\"},{\"path\":\"password\","
                        + "\"type\":\"string\"}]}}]";
        ProbePlanner.Plan plan = ProbePlanner.plan(apis, "http://h", "7");
        HttpRequestSpec login = plan.getSequence().getRequests().get(1);
        assertThat(login.getHeaders())
                .containsEntry("Content-Type", "application/x-www-form-urlencoded");
        assertThat(login.getBody()).isEqualTo("username=llmscan_7&password=LlmScan%237" + "9a");
    }

    @Test
    void shouldPreferPlainLoginOverTemplatedAuthCallback() {
        String apis =
                "[{\"method\":\"POST\",\"path\":\"/auth/openid/{provider}/callback\",\"requestBody\":"
                        + "{\"fields\":[{\"path\":\"passcode\",\"type\":\"string\"}]}},"
                        + "{\"method\":\"POST\",\"path\":\"/login\",\"requestBody\":{\"fields\":["
                        + "{\"path\":\"username\",\"type\":\"string\"},{\"path\":\"password\","
                        + "\"type\":\"string\"},{\"path\":\"totp_passcode\",\"type\":\"string\"}]}}]";
        com.fasterxml.jackson.databind.JsonNode login;
        try {
            login =
                    ProbePlanner.findLogin(
                            new com.fasterxml.jackson.databind.ObjectMapper().readTree(apis));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        assertThat(login.path("path").asText()).isEqualTo("/login");
    }

    @Test
    void shouldFillUuidAndSkipServerManagedFields() throws Exception {
        String apis =
                "[{\"method\":\"POST\",\"path\":\"/x\",\"requestBody\":{\"fields\":["
                        + "{\"path\":\"user_id\",\"type\":\"string(uuid)\"},{\"path\":\"created\","
                        + "\"type\":\"string\"},{\"path\":\"ids\",\"type\":\"[string(uuid)]\"}]}}]";
        var api = new com.fasterxml.jackson.databind.ObjectMapper().readTree(apis).get(0);
        var body = ProbePlanner.sampleBody(api, "1", true);
        assertThat(body).doesNotContainKey("created");
        assertThat(body.get("user_id").toString()).matches("[0-9a-f-]{36}");
        assertThat((java.util.List<?>) body.get("ids")).hasSize(1);
    }
<<<<<<< HEAD
=======
=======
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
