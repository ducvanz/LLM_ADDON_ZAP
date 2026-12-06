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
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

class CurlParserTest {

    // Chức năng: Kiểm tra điều kiện shouldParseMethodUrlHeadersAndBody.
    @Test
    void shouldParseMethodUrlHeadersAndBody() {
        HttpRequestSpec spec =
                CurlParser.parse(
                        "curl -X POST http://localhost:5002/users/v1/login "
                                + "-H 'Content-Type: application/json' "
                                + "-H \"Accept: application/json\" "
                                + "-d '{\"username\":\"name1\",\"password\":\"pass1\"}'");

        assertThat(spec).isNotNull();
        assertThat(spec.getMethod()).isEqualTo("POST");
        assertThat(spec.getUrl()).isEqualTo("http://localhost:5002/users/v1/login");
        assertThat(spec.getHeaders()).containsEntry("Content-Type", "application/json");
        assertThat(spec.getHeaders()).containsEntry("Accept", "application/json");
        assertThat(spec.getBody()).contains("\"username\":\"name1\"");
    }

    // Chức năng: Kiểm tra điều kiện shouldDefaultToPostWhenDataPresentAndGetOtherwise.
    @Test
    void shouldDefaultToPostWhenDataPresentAndGetOtherwise() {
        assertThat(CurlParser.parse("curl http://h/api --data 'x=1'").getMethod())
                .isEqualTo("POST");
        assertThat(CurlParser.parse("curl http://h/api").getMethod()).isEqualTo("GET");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleBareUrlAndLineContinuations.
    @Test
    void shouldHandleBareUrlAndLineContinuations() {
        HttpRequestSpec spec =
                CurlParser.parse(
                        "curl 'https://api.example.com/login' \\\n"
                                + "  -H 'Authorization: Bearer abc' \\\n"
                                + "  --data-raw '{\"q\":1}'");

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/login");
        assertThat(spec.getHeaders()).containsEntry("Authorization", "Bearer abc");
        assertThat(spec.getMethod()).isEqualTo("POST");
    }

    // Chức năng: Kiểm tra điều kiện shouldFoldCookieFlagIntoHeader.
    @Test
    void shouldFoldCookieFlagIntoHeader() {
        HttpRequestSpec spec =
                CurlParser.parse("curl http://h/api -b 'session=42' --request DELETE");

        assertThat(spec.getHeaders()).containsEntry("Cookie", "session=42");
        assertThat(spec.getMethod()).isEqualTo("DELETE");
    }

    // Chức năng: Kiểm tra điều kiện shouldParseWindowsCmdCaretEscapedCurl.
    @Test
    void shouldParseWindowsCmdCaretEscapedCurl() {
        String cmd =
                "curl --url ^\"http://localhost:3000/api/v1/auth/login^\" ^\n"
                        + "  -H ^\"Content-Type: application/json^\" ^\n"
                        + "  -H ^\"x-request-from: internal^\" ^\n"
                        + "  --data-raw ^\"^{^\\^\"email^\\^\":^\\^\"a^@b.com^\\^\"^}^\"";

        HttpRequestSpec spec = CurlParser.parse(cmd);

        assertThat(spec).isNotNull();
        assertThat(spec.getMethod()).isEqualTo("POST");
        assertThat(spec.getUrl()).isEqualTo("http://localhost:3000/api/v1/auth/login");
        assertThat(spec.getHeaders()).containsEntry("x-request-from", "internal");
        assertThat(spec.getBody()).isEqualTo("{\"email\":\"a@b.com\"}");
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnNullWhenNoUrl.
    @Test
    void shouldReturnNullWhenNoUrl() {
        assertThat(CurlParser.parse("curl -X POST -H 'A: b'")).isNull();
        assertThat(CurlParser.parse("")).isNull();
        assertThat(CurlParser.parse(null)).isNull();
    }
}
