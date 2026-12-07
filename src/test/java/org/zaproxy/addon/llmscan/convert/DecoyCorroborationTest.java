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

import org.junit.jupiter.api.Test;

class DecoyCorroborationTest {

    // Chức năng: Kiểm tra điều kiện shouldAddTheDecoyFieldToAJsonObjectBodyKeepingEverythingElse.
    @Test
    void shouldAddTheDecoyFieldToAJsonObjectBodyKeepingEverythingElse() {
        String body =
                DecoyCorroboration.addDecoyField(
                        "{\"balance\":987654,\"note\":\"x\"}", "llmscan_decoy_1", "zz-decoy-1");

        assertThat(body)
                .contains("\"balance\":987654")
                .contains("\"note\":\"x\"")
                .contains("\"llmscan_decoy_1\":\"zz-decoy-1\"");
    }

    // Chức năng: Kiểm tra điều kiện shouldRefuseANonObjectBodyInsteadOfGuessing.
    @Test
    void shouldRefuseANonObjectBodyInsteadOfGuessing() {
        assertThat(DecoyCorroboration.addDecoyField("[1,2,3]", "n", "v")).isNull();
        assertThat(DecoyCorroboration.addDecoyField("\"just a string\"", "n", "v")).isNull();
        assertThat(DecoyCorroboration.addDecoyField("not json", "n", "v")).isNull();
        assertThat(DecoyCorroboration.addDecoyField(null, "n", "v")).isNull();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // namesAndValuesShouldBeBuiltToNeverCollideWithARealSchema.
    @Test
    void namesAndValuesShouldBeBuiltToNeverCollideWithARealSchema() {
        assertThat(DecoyCorroboration.decoyName("123")).isEqualTo("llmscan_decoy_123");
        assertThat(DecoyCorroboration.decoyValue("123")).isEqualTo("zz-decoy-123");
    }
}
