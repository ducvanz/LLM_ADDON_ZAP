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

    @Test
    void shouldGenerateRunId() {
        assertThat(new ScanKnowledge().getRunId()).matches("\\d{6}");
    }
}
