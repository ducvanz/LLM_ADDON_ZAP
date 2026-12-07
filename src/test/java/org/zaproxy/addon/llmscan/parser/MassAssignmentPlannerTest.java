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

    // Chức năng: Kiểm tra điều kiện
    // shouldInjectUndocumentedAdminFlagIntoSignUpAndReadItBackAsTheNewUser.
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
                .contains("\"username\":\"llmscan_10000{{run_id}}\"");
        assertThat(steps.get(1).toString()).isEqualTo("POST http://h:5002/users/v1/login");
        assertThat(steps.get(1).getExtract()).containsKey(MassAssignmentPlanner.PROBE_TOKEN_ALIAS);
        assertThat(steps.get(2).toString()).isEqualTo("GET http://h:5002/users/v1/_debug");
        assertThat(steps.get(2).getHeaders())
                .containsEntry("Authorization", "Bearer {{probe_token}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldInjectEnumRoleIntoCreateAndReadBackFromListEndpoint.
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

    // Chức năng: Kiểm tra điều kiện shouldNotInjectFieldsFromAnotherResource.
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

    // Chức năng: Kiểm tra điều kiện shouldNotInjectFieldsTheWriteEndpointDocuments.
    @Test
    void shouldNotInjectFieldsTheWriteEndpointDocuments() {
        List<RequestSequence> plan = MassAssignmentPlanner.plan(APIS, "http://h", "1", true, 12);

        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .filteredOn(r -> r.getBody() != null && r.getUrl().endsWith("/register"))
                .allSatisfy(r -> assertThat(r.getBody()).doesNotContain("\"email\":true"));
    }

    // Chức năng: Kiểm tra điều kiện shouldSkipWritesThatNeedASessionWhenNotAuthenticated.
    @Test
    void shouldSkipWritesThatNeedASessionWhenNotAuthenticated() {
        List<RequestSequence> plan = MassAssignmentPlanner.plan(APIS, "http://h", "1", false, 12);

        assertThat(plan)
                .flatExtracting(RequestSequence::getRequests)
                .noneMatch(r -> r.getUrl().endsWith("/books/v1") && "POST".equals(r.getMethod()));
    }

    // Chức năng: Kiểm tra điều kiện shouldRespectMaximumAndIgnoreInvalidInput.
    @Test
    void shouldRespectMaximumAndIgnoreInvalidInput() {
        assertThat(MassAssignmentPlanner.plan(APIS, "http://h", "1", true, 1)).hasSize(1);
        assertThat(MassAssignmentPlanner.plan("not json", "http://h", "1", true, 5)).isEmpty();
        assertThat(MassAssignmentPlanner.plan(APIS, "", "1", true, 5)).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldRankPrivilegeFlagsAheadOfOtherCandidates.
    @Test
    void shouldRankPrivilegeFlagsAheadOfOtherCandidates() {
        assertThat(MassAssignmentPlanner.priority("admin", "boolean"))
                .isLessThan(MassAssignmentPlanner.priority("balance", "number"));
        assertThat(MassAssignmentPlanner.priority("hash", "string")).isEqualTo(9);
        assertThat(MassAssignmentPlanner.priority("isVerified", "string")).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldSpreadBudgetAcrossManyResourcesInsteadOfExhaustingItOnTheFirstOne.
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

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test resourceKeyUsesFirstMeaningfulSegment.
    @Test
    void resourceKeyUsesFirstMeaningfulSegment() {
        assertThat(MassAssignmentPlanner.resourceKey("/users/{id}")).isEqualTo("users");
        assertThat(MassAssignmentPlanner.resourceKey("/users/v1/register")).isEqualTo("users");
        assertThat(MassAssignmentPlanner.resourceKey("/api/v1/books/{id}")).isEqualTo("books");
        assertThat(MassAssignmentPlanner.resourceKey("/document-store/store"))
                .isEqualTo("document-store");
    }

    // Chức năng: Kiểm tra điều kiện shouldSpreadProbesOverCategoriesInsteadOfOnlyPrivilegeFlags.
    @Test
    void shouldSpreadProbesOverCategoriesInsteadOfOnlyPrivilegeFlags() {
        StringBuilder apis = new StringBuilder("[");
        for (String resource : List.of("widgets", "orders", "carts")) {
            apis.append(
                    "{\"method\":\"POST\",\"path\":\"/"
                            + resource
                            + "\","
                            + "\"requestBody\":{\"fields\":[{\"path\":\"title\",\"type\":\"string\"}]}},"
                            + "{\"method\":\"GET\",\"path\":\"/"
                            + resource
                            + "\","
                            + "\"responseBody\":[{\"fields\":["
                            + "{\"path\":\"admin\",\"type\":\"boolean\"},"
                            + "{\"path\":\"is_admin\",\"type\":\"boolean\"},"
                            + "{\"path\":\"balance\",\"type\":\"number\"},"
                            + "{\"path\":\"owner_id\",\"type\":\"string\"},"
                            + "{\"path\":\"id\",\"type\":\"string\"}]}]},");
        }
        apis.setLength(apis.length() - 1);
        apis.append("]");

        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(apis.toString(), "http://h", "100", false, 6);

        List<PropertyCategory> categories =
                plan.stream()
                        .map(
                                sequence ->
                                        PropertyCategory.of(
                                                sequence.getName()
                                                        .replaceAll("^det-overpost-|-\\d+$", ""),
                                                ""))
                        .toList();
        assertThat(categories).hasSize(6).doesNotContain(PropertyCategory.OTHER);
        assertThat(categories).containsOnlyOnce(PropertyCategory.IDENTITY);
        assertThat(categories.stream().distinct()).hasSizeGreaterThanOrEqualTo(4);
        assertThat(categories.stream().filter(c -> c == PropertyCategory.PRIVILEGE).count())
                .isLessThanOrEqualTo(2);
    }

    // Chức năng: Kiểm tra điều kiện shouldSendAClientChosenIdentifierThatIsUniquePerScenario.
    @Test
    void shouldSendAClientChosenIdentifierThatIsUniquePerScenario() {
        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(
                        "[{\"method\":\"POST\",\"path\":\"/widgets\",\"requestBody\":{\"fields\":"
                                + "[{\"path\":\"title\",\"type\":\"string\"}]}},"
                                + "{\"method\":\"GET\",\"path\":\"/widgets\",\"responseBody\":[{\"fields\":"
                                + "[{\"path\":\"id\",\"type\":\"string\"}]}]}]",
                        "http://h",
                        "100",
                        false,
                        3);

        assertThat(plan.get(0).getRequests().get(0).getBody()).contains("llmscan-id-{{run_id}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldNeverSkipAnOpenEndedResourceEvenFarDownAHugeSpec.
    @Test
    void shouldNeverSkipAnOpenEndedResourceEvenFarDownAHugeSpec() {
        // 30 ordinary resources come first in the spec, then one resource whose write schema
        // declares additionalProperties:true (Pydantic extra="allow" / FastAPI free-form body) -
        // exactly the shape of a real spec where that resource is alphabetically or positionally
        // late. A tiny budget (6) would normally exhaust the round-robin long before reaching it.
        StringBuilder apis = new StringBuilder("[");
        for (int i = 0; i < 30; i++) {
            apis.append(
                    "{\"method\":\"POST\",\"path\":\"/res"
                            + i
                            + "\","
                            + "\"requestBody\":{\"fields\":[{\"path\":\"title\",\"type\":\"string\"}]}},"
                            + "{\"method\":\"GET\",\"path\":\"/res"
                            + i
                            + "\","
                            + "\"responseBody\":[{\"fields\":[{\"path\":\"owner_id\",\"type\":\"string\"}]}]},");
        }
        apis.append(
                "{\"method\":\"POST\",\"path\":\"/feedback\","
                        + "\"requestBody\":{\"fields\":[{\"path\":\"type\",\"type\":\"string\"}],"
                        + "\"additionalProperties\":true}},"
                        // A paramless list reader, like the real OpenWebUI spec's
                        // /evaluations/feedbacks/all: no path parameter needs resolving.
                        + "{\"method\":\"GET\",\"path\":\"/feedback/all\","
                        + "\"responseBody\":[{\"fields\":[{\"path\":\"user_id\",\"type\":\"string\"}]}]}");
        apis.append("]");

        List<RequestSequence> plan =
                MassAssignmentPlanner.plan(apis.toString(), "http://h", "100", false, 6);

        assertThat(plan)
                .as("an open-ended resource must get a probe regardless of budget or spec size")
                .anyMatch(sequence -> sequence.getRequests().get(0).getUrl().contains("/feedback"));
    }

    // Chức năng: Kiểm tra điều kiện shouldRecogniseAdditionalPropertiesTrueAsOpenEnded.
    @Test
    void shouldRecogniseAdditionalPropertiesTrueAsOpenEnded() {
        com.fasterxml.jackson.databind.JsonNode openEnded =
                parseFirst(
                        "[{\"method\":\"POST\",\"path\":\"/x\",\"requestBody\":"
                                + "{\"fields\":[],\"additionalProperties\":true}}]");
        com.fasterxml.jackson.databind.JsonNode closed =
                parseFirst(
                        "[{\"method\":\"POST\",\"path\":\"/x\",\"requestBody\":"
                                + "{\"fields\":[]}}]");

        assertThat(MassAssignmentPlanner.isOpenEnded(openEnded)).isTrue();
        assertThat(MassAssignmentPlanner.isOpenEnded(closed)).isFalse();
    }

    // Chức năng: Phân tích dữ liệu đầu vào thành cấu trúc dữ liệu.
    private static com.fasterxml.jackson.databind.JsonNode parseFirst(String apisJson) {
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().readTree(apisJson).get(0);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldGenerateAnIdCollisionProbeWhenTheWriteAcceptsAClientChosenId.
    @Test
    void shouldGenerateAnIdCollisionProbeWhenTheWriteAcceptsAClientChosenId() {
        String apis =
                "[{\"method\":\"POST\",\"path\":\"/tools\",\"requestBody\":{\"fields\":"
                        + "[{\"path\":\"id\",\"type\":\"string\"},{\"path\":\"name\",\"type\":\"string\"}]}},"
                        + "{\"method\":\"GET\",\"path\":\"/tools/{id}\",\"responseBody\":[{\"fields\":"
                        + "[{\"path\":\"id\",\"type\":\"string\"},{\"path\":\"name\",\"type\":\"string\"}]}]}]";

        List<RequestSequence> plan = MassAssignmentPlanner.plan(apis, "http://h", "100", false, 6);

        assertThat(plan).anyMatch(s -> s.getName().startsWith("det-idcollision-"));
        RequestSequence collision =
                plan.stream()
                        .filter(s -> s.getName().startsWith("det-idcollision-"))
                        .findFirst()
                        .get();
        assertThat(collision.getRequests()).hasSize(3);
        assertThat(collision.getRequests().get(0).getBody())
                .contains("\"id\":\"llmscan-collide-100");
        assertThat(collision.getRequests().get(1).getBody())
                .contains(
                        collision
                                .getRequests()
                                .get(0)
                                .getBody()
                                .replaceAll(".*\"id\":(\"[^\"]+\").*", "$1"));
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldNotGenerateAnIdCollisionProbeWithoutAClientSettableIdOrAMarkerField.
    @Test
    void shouldNotGenerateAnIdCollisionProbeWithoutAClientSettableIdOrAMarkerField() {
        String noId =
                "[{\"method\":\"POST\",\"path\":\"/widgets\",\"requestBody\":{\"fields\":"
                        + "[{\"path\":\"name\",\"type\":\"string\"}]}}]";
        String noMarker =
                "[{\"method\":\"POST\",\"path\":\"/widgets\",\"requestBody\":{\"fields\":"
                        + "[{\"path\":\"id\",\"type\":\"string\"}]}}]";

        assertThat(MassAssignmentPlanner.plan(noId, "http://h", "1", false, 6))
                .noneMatch(s -> s.getName().startsWith("det-idcollision-"));
        assertThat(MassAssignmentPlanner.plan(noMarker, "http://h", "1", false, 6))
                .noneMatch(s -> s.getName().startsWith("det-idcollision-"));
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldPreferARecordOwnershipIdentityFieldOverAPlainForeignKeyReference.
    @Test
    void shouldPreferARecordOwnershipIdentityFieldOverAPlainForeignKeyReference() {
        // Both "user_id" (who performed this action) and "model_id" (which other resource this
        // references) are IDENTITY-category, but only the former is identity-spoofing evidence.
        String apis =
                "[{\"method\":\"POST\",\"path\":\"/feedback\",\"requestBody\":{\"fields\":"
                        + "[{\"path\":\"type\",\"type\":\"string\"}]}},"
                        + "{\"method\":\"GET\",\"path\":\"/feedback/all\",\"responseBody\":[{\"fields\":"
                        + "[{\"path\":\"model_id\",\"type\":\"string\"},{\"path\":\"user_id\",\"type\":\"string\"}]}]}]";

        List<RequestSequence> plan = MassAssignmentPlanner.plan(apis, "http://h", "1", true, 1);

        assertThat(plan).hasSize(1);
        assertThat(plan.get(0).getRequests().get(0).getBody()).contains("\"user_id\"");
    }
}
