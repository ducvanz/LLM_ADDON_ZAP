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

import java.util.List;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

class MassAssignmentPlannerTest {

    /**
     * Shaped like the extractor output for a sign-up API: the admin flag is returned by a
     * user-family read endpoint ({@code /users/v1/_debug}) but not accepted by the sign-up body;
     * books are a separate resource whose write is protected.
     */
    private static final String APIS =
            """
            [
              {"method":"POST","path":"/users/v1/register","requestBody":{"fields":[
                {"path":"email","type":"string"},{"path":"password","type":"string"},
                {"path":"username","type":"string"}]}},
              {"method":"POST","path":"/users/v1/login","requestBody":{"fields":[
                {"path":"password","type":"string"},{"path":"username","type":"string"}]}},
              {"method":"GET","path":"/users/v1/_debug","auth":["bearer"],"responseBody":[{"fields":[
                {"path":"admin","type":"boolean"},{"path":"email","type":"string"},
                {"path":"username","type":"string"}]}]},
              {"method":"GET","path":"/users/v1/{username}","responseBody":[{"fields":[
                {"path":"email","type":"string"},{"path":"username","type":"string"}]}]},
              {"method":"POST","path":"/books/v1","auth":["bearer"],"requestBody":{"fields":[
                {"path":"book_title","type":"string"},{"path":"secret","type":"string"}]},
               "responseBody":[{"fields":[{"path":"book_title","type":"string"},
                {"path":"discount","type":"number"}]}]},
              {"method":"GET","path":"/books/v1","auth":["bearer"],"responseBody":[{"fields":[
                {"path":"book_title","type":"string"},{"path":"discount","type":"number"}]}]}
            ]
            """;

    /**
     * OWASP-style spec: list endpoints return objects; role is an enum returned but not writable.
     */
    private static final String OWASP =
            """
            [
              {"method":"GET","path":"/users","responseBody":[{"fields":[
                {"path":"role","type":"string[enum:ROLE_USER,ROLE_ADMIN]"},
                {"path":"balance","type":"number(float)"},{"path":"userName","type":"string"},
                {"path":"id","type":"integer"}]}]},
              {"method":"POST","path":"/users","requestBody":{"fields":[
                {"path":"password","type":"string"},{"path":"userName","type":"string"}]},
               "responseBody":[{"fields":[
                {"path":"role","type":"string[enum:ROLE_USER,ROLE_ADMIN]"},
                {"path":"balance","type":"number(float)"},{"path":"userName","type":"string"}]}]},
              {"method":"POST","path":"/books","requestBody":{"fields":[
                {"path":"title","type":"string"},{"path":"price","type":"number(float)"}]},
               "responseBody":[{"fields":[{"path":"title","type":"string"},
                {"path":"price","type":"number(float)"}]}]}
            ]
            """;

    @Test
    void shouldInjectUndocumentedAdminFlagIntoSignUpAndReadItBackAsTheNewUser() {
        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(APIS, "http://h:5002/", "1000", true, 12);

        RequestSequence first = plan.get(0);
        List<HttpRequestSpec> steps = first.getRequests();
        assertThat(first.getName()).startsWith("det-overpost-admin-");
        assertThat(steps.get(0).toString()).isEqualTo("POST http://h:5002/users/v1/register");
        assertThat(steps.get(0).getBody())
                .contains("\"admin\":true")
                .contains("\"username\":\"llmscan_10000\"");
        assertThat(steps.get(1).toString()).isEqualTo("POST http://h:5002/users/v1/login");
        assertThat(steps.get(1).getExtract()).containsKey(MassAssignmentPlanner.PROBE_TOKEN_ALIAS);
        assertThat(steps.get(2).toString()).isEqualTo("GET http://h:5002/users/v1/_debug");
        assertThat(steps.get(2).getHeaders())
                .containsEntry("Authorization", "Bearer {{probe_token}}");
    }

    @Test
    void shouldInjectEnumRoleIntoCreateAndReadBackFromListEndpoint() {
        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(OWASP, "http://h:8081", "1", false, 12);

        RequestSequence role =
                plan.stream()
                        .filter(s -> s.getName().startsWith("det-overpost-role-"))
                        .findFirst()
                        .orElseThrow();
        assertThat(role.getRequests().get(0).toString()).isEqualTo("POST http://h:8081/users");
        assertThat(role.getRequests().get(0).getBody()).contains("\"role\":\"ROLE_ADMIN\"");
        assertThat(role.getRequests().get(role.getRequests().size() - 1).toString())
                .isEqualTo("GET http://h:8081/users");
    }

    @Test
    void shouldNotInjectFieldsFromAnotherResource() {
        List<RequestSequence> plan = MassAssignmentPlanner.plan(OWASP, "http://h", "1", false, 12);

        // role/balance belong to /users; the /books write must not receive them, and /users must
        // not
        // receive the book-only price.
        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .filteredOn(r -> r.getBody() != null && r.getUrl().endsWith("/books"))
                .allSatisfy(
                        r ->
                                assertThat(r.getBody())
                                        .doesNotContain("role")
                                        .doesNotContain("balance"));
        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .filteredOn(r -> r.getBody() != null && r.getUrl().endsWith("/users"))
                .allSatisfy(r -> assertThat(r.getBody()).doesNotContain("\"price\""));
    }

    @Test
    void shouldNotInjectFieldsTheWriteEndpointDocuments() {
        List<RequestSequence> plan = MassAssignmentPlanner.plan(APIS, "http://h", "1", true, 12);

        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .filteredOn(r -> r.getBody() != null && r.getUrl().endsWith("/register"))
                .allSatisfy(r -> assertThat(r.getBody()).doesNotContain("\"email\":true"));
    }

    @Test
    void shouldSkipWritesThatNeedASessionWhenNotAuthenticated() {
        List<RequestSequence> plan = MassAssignmentPlanner.plan(APIS, "http://h", "1", false, 12);

        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .noneMatch(r -> r.getUrl().endsWith("/books/v1") && "POST".equals(r.getMethod()));
    }

    @Test
    void shouldRespectMaximumAndIgnoreInvalidInput() {
        assertThat(MassAssignmentPlanner.plan(APIS, "http://h", "1", true, 1)).hasSize(1);
        assertThat(MassAssignmentPlanner.plan("not json", "http://h", "1", true, 5)).isEmpty();
        assertThat(MassAssignmentPlanner.plan(APIS, "", "1", true, 5)).isEmpty();
    }

    @Test
    void shouldRankPrivilegeFlagsAheadOfOtherCandidates() {
        assertThat(MassAssignmentPlanner.priority("admin", "boolean"))
                .isLessThan(MassAssignmentPlanner.priority("balance", "number"));
        assertThat(MassAssignmentPlanner.priority("hash", "string")).isEqualTo(9);
        assertThat(MassAssignmentPlanner.priority("isVerified", "string")).isEqualTo(1);
    }

    @Test
    void shouldSpreadBudgetAcrossManyResourcesInsteadOfExhaustingItOnTheFirstOne() {
        // 30 independent resources, each with a GET (array response exposing "role") and a POST
        // (no role in its own request). With a budget smaller than the resource count, every probe
        // must land on a different resource - a large real-world API (100+ operations) must not
        // have
        // its whole budget consumed by the first one or two resources encountered.
        StringBuilder apis = new StringBuilder("[");
        for (int i = 0; i < 30; i++) {
            if (i > 0) apis.append(',');
            apis.append(
                    "{\"method\":\"GET\",\"path\":\"/res"
                            + i
                            + "\",\"responseBody\":[{\"fields\":[{\"path\":\"role\",\"type\":\"string\"}]}]},"
                            + "{\"method\":\"POST\",\"path\":\"/res"
                            + i
                            + "\",\"requestBody\":{\"fields\":[{\"path\":\"name\",\"type\":\"string\"}]},"
                            + "\"responseBody\":[{\"fields\":[{\"path\":\"role\",\"type\":\"string\"}]}]}");
        }
        apis.append(']');

        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(apis.toString(), "http://h", "1", false, 10);

        assertThat(plan).hasSize(10);
        java.util.Set<String> resourcesTouched = new java.util.HashSet<>();
        for (RequestSequence s : plan) {
            resourcesTouched.add(s.getRequests().get(0).getUrl());
        }
        assertThat(resourcesTouched).hasSize(10);
    }

    @Test
    void resourceKeyUsesFirstMeaningfulSegment() {
        assertThat(MassAssignmentPlanner.resourceKey("/users/{id}")).isEqualTo("users");
        assertThat(MassAssignmentPlanner.resourceKey("/users/v1/register")).isEqualTo("users");
        assertThat(MassAssignmentPlanner.resourceKey("/api/v1/books/{id}")).isEqualTo("books");
        assertThat(MassAssignmentPlanner.resourceKey("/document-store/store"))
                .isEqualTo("document-store");
    }
}
