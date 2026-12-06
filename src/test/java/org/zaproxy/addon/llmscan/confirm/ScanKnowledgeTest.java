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
package org.zaproxy.addon.llmscan.confirm;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.confirm.EchoCheck.Step;

class ScanKnowledgeTest {

    private static final String SPEC =
            "[{\"method\":\"GET\",\"path\":\"/api/Service/{id}\",\"responseBody\":[{\"status\":\"200\","
                    + "\"fields\":[{\"path\":\"id\"},{\"path\":\"name\"},{\"path\":\"comment\"}]}]},"
                    + "{\"method\":\"GET\",\"path\":\"/api/Other/{id}\",\"responseBody\":[{\"status\":\"200\","
                    + "\"fields\":[{\"path\":\"secret\"}]}]}]";

    // Chức năng: Kiểm tra điều kiện shouldReportDeclaredFieldsThatLiveResponsesNeverReturn.
    @Test
    void shouldReportDeclaredFieldsThatLiveResponsesNeverReturn() {
        ScanKnowledge knowledge = new ScanKnowledge();
        knowledge.setSpec(SPEC);
        knowledge.recordBaseline(
                List.of(
                        new Step("POST", "http://h/api/Service", "{\"name\":\"x\"}", 200, ""),
                        new Step(
                                "GET",
                                "http://h/api/Service/1",
                                null,
                                200,
                                "{\"id\":1,\"name\":\"x\"}")));

        String text = knowledge.describe();

        assertThat(text).contains("comment");
        // /api/Other was never observed, so nothing is claimed about it.
        assertThat(text).doesNotContain("secret");
        assertThat(text).contains("name");
        assertThat(knowledge.getKnownGoodWrites()).containsExactly("name");
    }

    // Chức năng: Kiểm tra điều kiện shouldReportPropertiesSentButAlwaysReturnedEmpty.
    @Test
    void shouldReportPropertiesSentButAlwaysReturnedEmpty() {
        ScanKnowledge knowledge = new ScanKnowledge();
        knowledge.recordBaseline(
                List.of(
                        new Step(
                                "POST",
                                "http://h/u",
                                "{\"username\":\"a\",\"password\":\"p\"}",
                                200,
                                ""),
                        new Step(
                                "GET",
                                "http://h/u/1",
                                null,
                                200,
                                "{\"username\":\"a\",\"password\":null,\"role\":null}")));

        String text = knowledge.describe();

        assertThat(text).contains("password");
        // role was never sent, so a null role says nothing about whether it is writable.
        assertThat(text).doesNotContain("role");
    }

    // Chức năng: Kiểm tra điều kiện shouldGenerateRunId.
    @Test
    void shouldGenerateRunId() {
        ScanKnowledge knowledge = new ScanKnowledge();
        java.util.Set<String> ids = new java.util.HashSet<>();
        for (int i = 0; i < 500; i++) {
            String id = knowledge.newRunId();
            assertThat(id).matches("\\d{6}");
            assertThat(ids.add(id)).as("run id %s repeated", id).isTrue();
        }
    }

    // Chức năng: Kiểm tra điều kiện shouldRememberAcceptedAndRejectedAccountSteps.
    @Test
    void shouldRememberAcceptedAndRejectedAccountSteps() {
        ScanKnowledge knowledge = new ScanKnowledge();
        knowledge.recordAccountStep(
                "registration",
                "POST",
                "http://t/signup",
                "{\"email\":\"u424242@x.com\"}",
                200,
                "{\"token\":\"abcdefghijklmnop\"}",
                "424242");
        knowledge.recordAccountStep(
                "registration",
                "POST",
                "http://t/signup",
                "{\"profile_image_url\":\"bad\"}",
                422,
                "{\"detail\":\"Invalid profile image URL\"}",
                "424242");

        String text = knowledge.describe();

        assertThat(text)
                .contains("ACCEPTED")
                .contains("u{{run_id}}@x.com")
                .contains("REJECTED")
                .contains("HTTP 422")
                .contains("Invalid profile image URL");
        assertThat(text).doesNotContain("abcdefghijklmnop");
    }

    // Chức năng: Kiểm tra điều kiện shouldSteerTowardsCategoriesNotInjectedYet.
    @Test
    void shouldSteerTowardsCategoriesNotInjectedYet() {
        ScanKnowledge knowledge = new ScanKnowledge();
        assertThat(knowledge.describe()).doesNotContain("categories");

        knowledge.recordProbedProperties(java.util.List.of("is_admin", "role", "name"));
        String text = knowledge.describe();

        assertThat(text)
                .contains("privilege/role x2")
                .contains("NOT yet injected")
                .contains("financial values")
                .contains("identifiers and audit fields");
        assertThat(text).doesNotContain("workflow state and flags x");
    }

    // Chức năng: Kiểm tra điều kiện shouldSurfaceOpenEndedWriteEndpointsAsHighPriorityTargets.
    @Test
    void shouldSurfaceOpenEndedWriteEndpointsAsHighPriorityTargets() {
        ScanKnowledge knowledge = new ScanKnowledge();
        knowledge.setSpec(
                "[{\"method\":\"POST\",\"path\":\"/api/v1/evaluations/feedback\","
                        + "\"requestBody\":{\"fields\":[{\"path\":\"type\",\"type\":\"string\"}],"
                        + "\"additionalProperties\":true}},"
                        + "{\"method\":\"POST\",\"path\":\"/api/v1/users\","
                        + "\"requestBody\":{\"fields\":[{\"path\":\"name\",\"type\":\"string\"}]}}]");

        String text = knowledge.describe();

        assertThat(text)
                .contains("additionalProperties")
                .contains("POST /api/v1/evaluations/feedback")
                .doesNotContain("POST /api/v1/users\n");
    }
}
