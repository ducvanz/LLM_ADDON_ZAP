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

class PropertyCategoryTest {

    // Chức năng: Kiểm tra điều kiện shouldGroupPropertiesByWhatTheyLetAnAttackerChange.
    @Test
    void shouldGroupPropertiesByWhatTheyLetAnAttackerChange() {
        assertThat(PropertyCategory.of("is_admin", "boolean"))
                .isEqualTo(PropertyCategory.PRIVILEGE);
        assertThat(PropertyCategory.of("role", "string")).isEqualTo(PropertyCategory.PRIVILEGE);
        assertThat(PropertyCategory.of("balance", "number")).isEqualTo(PropertyCategory.FINANCIAL);
        assertThat(PropertyCategory.of("price", "")).isEqualTo(PropertyCategory.FINANCIAL);
        assertThat(PropertyCategory.of("verified", "")).isEqualTo(PropertyCategory.STATE);
        assertThat(PropertyCategory.of("anything", "boolean")).isEqualTo(PropertyCategory.STATE);
        assertThat(PropertyCategory.of("owner_id", "")).isEqualTo(PropertyCategory.OWNERSHIP);
        assertThat(PropertyCategory.of("id", "")).isEqualTo(PropertyCategory.IDENTITY);
        assertThat(PropertyCategory.of("customer_id", "")).isEqualTo(PropertyCategory.IDENTITY);
        assertThat(PropertyCategory.of("userId", "")).isEqualTo(PropertyCategory.IDENTITY);
        assertThat(PropertyCategory.of("created_at", "")).isEqualTo(PropertyCategory.IDENTITY);
        assertThat(PropertyCategory.of("valid", "")).isEqualTo(PropertyCategory.OTHER);
        assertThat(PropertyCategory.of("note", "")).isEqualTo(PropertyCategory.OTHER);
    }
}
