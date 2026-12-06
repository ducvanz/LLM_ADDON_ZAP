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
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

class ScenarioAliasIsolatorTest {

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test step.
    private static HttpRequestSpec step(
            String url, Map<String, String> headers, Map<String, String> extract) {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("POST");
        spec.setUrl(url);
        spec.setHeaders(new LinkedHashMap<>(headers));
        spec.setExtract(new LinkedHashMap<>(extract));
        return spec;
    }

    // Chức năng: Kiểm tra điều kiện shouldRenameASharedAliasExtractedByTheScenarioAndItsLaterUses.
    @Test
    void shouldRenameASharedAliasExtractedByTheScenarioAndItsLaterUses() {
        HttpRequestSpec before =
                step("http://t/a", Map.of("Authorization", "Bearer {{auth_token}}"), Map.of());
        HttpRequestSpec signin =
                step("http://t/signin", Map.of(), Map.of("auth_token", "token", "uid", "id"));
        HttpRequestSpec after =
                step("http://t/me", Map.of("Authorization", "Bearer {{auth_token}}"), Map.of());
        after.setMatching("check {{auth_token}} user");
        RequestSequence sequence = new RequestSequence();
        sequence.setRequests(List.of(before, signin, after));

        Map<String, String> renamed =
                ScenarioAliasIsolator.isolate(sequence, Set.of("auth_token"), "423687");

        assertThat(renamed).containsExactly(Map.entry("auth_token", "auth_token_423687"));
        assertThat(before.getHeaders()).containsEntry("Authorization", "Bearer {{auth_token}}");
        assertThat(signin.getExtract())
                .containsEntry("auth_token_423687", "token")
                .containsEntry("uid", "id")
                .doesNotContainKey("auth_token");
        assertThat(after.getHeaders())
                .containsEntry("Authorization", "Bearer {{auth_token_423687}}");
        assertThat(after.getMatching()).isEqualTo("check {{auth_token_423687}} user");
    }

    // Chức năng: Kiểm tra điều kiện shouldLeaveASequenceThatOnlyUsesTheSharedSessionUntouched.
    @Test
    void shouldLeaveASequenceThatOnlyUsesTheSharedSessionUntouched() {
        HttpRequestSpec read =
                step("http://t/me", Map.of("Authorization", "Bearer {{auth_token}}"), Map.of());
        RequestSequence sequence = new RequestSequence();
        sequence.setRequests(List.of(read));

        assertThat(ScenarioAliasIsolator.isolate(sequence, Set.of("auth_token"), "1")).isEmpty();
        assertThat(read.getHeaders()).containsEntry("Authorization", "Bearer {{auth_token}}");
    }
}
