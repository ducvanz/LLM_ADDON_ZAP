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

class AuthConfigTest {

    // Chức năng: Kiểm tra điều kiện shouldParseMultipleHeaderLinesIntoOrderedMap.
    @Test
    void shouldParseMultipleHeaderLinesIntoOrderedMap() {
        AuthConfig auth =
                AuthConfig.fromHeaderText(
                        "Cookie: token=abc; connect.sid=xyz\n"
                                + "x-request-from: internal\n"
                                + "\n"
                                + "notaheader\n"
                                + "Authorization: Bearer t");

        assertThat(auth.mode()).isEqualTo(AuthConfig.Mode.HEADER);
        assertThat(auth.headers())
                .containsEntry("Cookie", "token=abc; connect.sid=xyz")
                .containsEntry("x-request-from", "internal")
                .containsEntry("Authorization", "Bearer t")
                .hasSize(3);
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnNoneWhenNothingUseful.
    @Test
    void shouldReturnNoneWhenNothingUseful() {
        assertThat(AuthConfig.fromHeaderText("").mode()).isEqualTo(AuthConfig.Mode.NONE);
        assertThat(AuthConfig.fromHeaderText("   \n no-colon-line ").mode())
                .isEqualTo(AuthConfig.Mode.NONE);
        assertThat(AuthConfig.none().isEnabled()).isFalse();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test fromShouldPreferLoginCurlOverHeaders.
    @Test
    void fromShouldPreferLoginCurlOverHeaders() {
        AuthConfig auth = AuthConfig.from("X: y", "curl http://h/login -d x=1", "{}");
        assertThat(auth.mode()).isEqualTo(AuthConfig.Mode.LOGIN);
        assertThat(auth.loginCurl()).contains("http://h/login");
    }
}
