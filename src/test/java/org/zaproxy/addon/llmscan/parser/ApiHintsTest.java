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

import org.junit.jupiter.api.Test;

class ApiHintsTest {

    private static final String TOGGLE =
            "[{\"method\":\"POST\",\"path\":\"/api/User\",\"auth\":[\"Bearer\"],"
                    + "\"requestBody\":{\"fields\":[{\"path\":\"name\",\"type\":\"string\"}]}},"
                    + "{\"method\":\"POST\",\"path\":\"/api/User/auth\","
                    + "\"requestBody\":{\"fields\":[{\"path\":\"name\",\"type\":\"string\"},"
                    + "{\"path\":\"password\",\"type\":\"string\"}]}},"
                    + "{\"method\":\"GET\",\"path\":\"/api/Service\",\"auth\":[\"Bearer\"]}]";

    // Chức năng: Kiểm tra điều kiện shouldDetectLoginEndpointAndEmptyCreateResponses.
    @Test
    void shouldDetectLoginEndpointAndEmptyCreateResponses() {
        String hints = ApiHints.build(TOGGLE);

        assertThat(hints).contains("POST /api/User/auth").contains("[name, password]");
        assertThat(hints).contains("CREATE HINT").contains("/api/User");
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnEmptyForUnparseableInput.
    @Test
    void shouldReturnEmptyForUnparseableInput() {
        assertThat(ApiHints.build("not json")).isEmpty();
        assertThat(ApiHints.build("{}")).isEmpty();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test tokenFieldWordingChangesOnlyWhenRequested.
    @Test
    void tokenFieldWordingChangesOnlyWhenRequested() {
        String unchanged = ApiHints.build(TOGGLE);

        assertThat(ApiHints.build(TOGGLE, false)).isEqualTo(unchanged);
        assertThat(unchanged).contains("response shape is not documented");
        assertThat(ApiHints.build(TOGGLE, true))
                .contains("<token field>")
                .doesNotContain("response shape is not documented");
    }
}
