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
import org.zaproxy.addon.llmscan.parser.model.ImportResult;

class LlmResponseParserTest {

    private final LlmResponseParser parser = new LlmResponseParser();

    @Test
    void shouldParseFencedJsonWithSequences() {
        String raw =
                "Sure, here you go:\n```json\n"
                        + "{\"sequences\":[{\"name\":\"create-get\",\"requests\":["
                        + "{\"method\":\"post\",\"url\":\"https://api.example.com/users\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},\"body\":\"{}\"},"
                        + "{\"method\":\"GET\",\"url\":\"https://api.example.com/users/1\"}"
                        + "]}]}\n```";

        ImportResult result = parser.parse(raw);

        assertThat(result.getSequences()).hasSize(1);
        assertThat(result.getSequences().get(0).getRequests()).hasSize(2);
        assertThat(result.getSequences().get(0).getRequests().get(0).getMethod()).isEqualTo("POST");
        assertThat(result.getRejected()).isEmpty();
    }

    @Test
    void shouldRejectRequestsWithoutAbsoluteUrl() {
        String raw = "{\"requests\":[{\"method\":\"GET\",\"url\":\"/relative/path\"}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isZero();
        assertThat(result.getRejected()).hasSize(1);
    }

    @Test
    void shouldAcceptBareArrayShape() {
        String raw = "[{\"method\":\"GET\",\"url\":\"https://api.example.com/ping\"}]";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isEqualTo(1);
    }

    @Test
    void shouldHandleGarbageGracefully() {
        ImportResult result = parser.parse("not json at all, sorry, I can't help with that");

        assertThat(result.getSequences()).isEmpty();
        assertThat(result.getRejected()).isNotEmpty();
    }

    @Test
    void shouldRejectUnsupportedScheme() {
        String raw = "[{\"method\":\"GET\",\"url\":\"ftp://example.com/x\"}]";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isZero();
    }
}
