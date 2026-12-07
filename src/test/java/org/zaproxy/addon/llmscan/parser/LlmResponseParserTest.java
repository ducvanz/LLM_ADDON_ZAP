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

import java.util.LinkedHashMap;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.convert.RequestCache;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.ImportResult;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

class LlmResponseParserTest {

    private final LlmResponseParser parser = new LlmResponseParser();

    // Chức năng: Kiểm tra điều kiện shouldParseFencedJsonWithSequences.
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

    // Chức năng: Kiểm tra điều kiện shouldRejectRequestsWithoutAbsoluteUrl.
    @Test
    void shouldRejectRequestsWithoutAbsoluteUrl() {
        String raw = "{\"requests\":[{\"method\":\"GET\",\"url\":\"/relative/path\"}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isZero();
        assertThat(result.getRejected()).hasSize(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldAcceptBareArrayShape.
    @Test
    void shouldAcceptBareArrayShape() {
        String raw = "[{\"method\":\"GET\",\"url\":\"https://api.example.com/ping\"}]";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleGarbageGracefully.
    @Test
    void shouldHandleGarbageGracefully() {
        ImportResult result = parser.parse("not json at all, sorry, I can't help with that");

        assertThat(result.getSequences()).isEmpty();
        assertThat(result.getRejected()).isNotEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectUnsupportedScheme.
    @Test
    void shouldRejectUnsupportedScheme() {
        String raw = "[{\"method\":\"GET\",\"url\":\"ftp://example.com/x\"}]";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isZero();
    }

    // Chức năng: Kiểm tra điều kiện shouldParseExtractField.
    @Test
    void shouldParseExtractField() {
        String raw =
                "{\"sequences\":[{\"name\":\"login-and-profile\",\"requests\":["
                        + "{\"method\":\"POST\",\"url\":\"https://api.example.com/login\","
                        + "\"body\":\"{\\\"username\\\":\\\"user\\\",\\\"password\\\":\\\"pass\\\"}\","
                        + "\"extract\":{\"auth_token\":\"token\"}},"
                        + "{\"method\":\"GET\",\"url\":\"https://api.example.com/profile\","
                        + "\"headers\":{\"Authorization\":\"Bearer {{auth_token}}\"}}"
                        + "]}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.getSequences()).hasSize(1);
        RequestSequence seq = result.getSequences().get(0);
        assertThat(seq.getRequests()).hasSize(2);

        assertThat(seq.getRequests().get(0).getExtract()).containsEntry("auth_token", "token");
        assertThat(seq.getRequests().get(1).getExtract()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleMissingExtractField.
    @Test
    void shouldHandleMissingExtractField() {
        String raw = "[{\"method\":\"GET\",\"url\":\"https://api.example.com/data\"}]";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isEqualTo(1);
        assertThat(result.getSequences().get(0).getRequests().get(0).getExtract()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldPopulateCacheFromExtractAndResolveSubsequentRequest.
    @Test
    void shouldPopulateCacheFromExtractAndResolveSubsequentRequest() {
        String raw =
                "{\"sequences\":[{\"name\":\"login-inject\",\"requests\":["
                        + "{\"method\":\"POST\",\"url\":\"https://api.example.com/login\","
                        + "\"body\":\"{\\\"username\\\":\\\"alice\\\",\\\"password\\\":\\\"pass\\\"}\","
                        + "\"extract\":{\"alice_token\":\"auth_token\"}},"
                        + "{\"method\":\"PUT\",\"url\":\"https://api.example.com/users/1\","
                        + "\"headers\":{\"Authorization\":\"Bearer {{alice_token}}\"},"
                        + "\"body\":\"{\\\"role\\\":\\\"admin\\\"}\",\"extract\":{}}"
                        + "]}]}";

        ImportResult result = parser.parse(raw);
        assertThat(result.getRejected()).isEmpty();
        RequestSequence seq = result.getSequences().get(0);
        assertThat(seq.getRequests()).hasSize(2);
        HttpRequestSpec login = seq.getRequests().get(0);
        HttpRequestSpec inject = seq.getRequests().get(1);

        assertThat(login.getExtract()).containsEntry("alice_token", "auth_token");

        RequestCache cache = new RequestCache();
        cache.extractFromResponse("{\"auth_token\": \"1234567\"}", login.getExtract());

        assertThat(cache.get("alice_token")).isEqualTo("1234567");

        inject.resolvePlaceholders(cache.entries());
        assertThat(inject.getHeaders().get("Authorization")).isEqualTo("Bearer 1234567");
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldParseRegisterAndLoginSequencesAndCacheTokenForLaterRequest.
    @Test
    void shouldParseRegisterAndLoginSequencesAndCacheTokenForLaterRequest() {
        String raw =
                "{\"sequences\":["
                        + "{\"name\":\"register-test-user\",\"requests\":[{"
                        + "\"method\":\"POST\",\"url\":\"http://localhost:5002/users/v1/register\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},"
                        + "\"body\":\"{\\\"email\\\":\\\"testuser@example.com\\\",\\\"username\\\":\\\"testuser\\\",\\\"password\\\":\\\"P@ssw0rd!\\\"}\","
                        + "\"extract\":{}}]},"
                        + "{\"name\":\"login-and-get-token\",\"requests\":[{"
                        + "\"method\":\"POST\",\"url\":\"http://localhost:5002/users/v1/login\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},"
                        + "\"body\":\"{\\\"username\\\":\\\"testuser\\\",\\\"password\\\":\\\"P@ssw0rd!\\\"}\","
                        + "\"extract\":{\"auth_token\":\"auth_token\"}}]}"
                        + "]}";

        ImportResult result = parser.parse(raw);
        assertThat(result.getRejected()).isEmpty();
        assertThat(result.getSequences()).hasSize(2);

        RequestSequence register = result.getSequences().get(0);
        assertThat(register.getName()).isEqualTo("register-test-user");
        assertThat(register.getRequests()).hasSize(1);
        assertThat(register.getRequests().get(0).getExtract()).isEmpty();

        RequestSequence login = result.getSequences().get(1);
        assertThat(login.getName()).isEqualTo("login-and-get-token");
        assertThat(login.getRequests()).hasSize(1);
        assertThat(login.getRequests().get(0).getExtract())
                .containsEntry("auth_token", "auth_token");

        RequestCache cache = new RequestCache();
        cache.extractFromResponse(
                "{\"message\": \"user created\"}", register.getRequests().get(0).getExtract());
        cache.extractFromResponse(
                "{\"auth_token\": \"tok-abc-123\"}", login.getRequests().get(0).getExtract());

        assertThat(cache.get("auth_token")).isEqualTo("tok-abc-123");

        HttpRequestSpec me = new HttpRequestSpec();
        me.setMethod("GET");
        me.setUrl("http://localhost:5002/users/v1/me");
        me.setBody("");
        var meHeaders = new LinkedHashMap<String, String>();
        meHeaders.put("Authorization", "Bearer {{auth_token}}");
        me.setHeaders(meHeaders);

        me.resolvePlaceholders(cache.entries());

        assertThat(me.getHeaders().get("Authorization")).isEqualTo("Bearer tok-abc-123");
        assertThat(me.getUnresolvedPlaceholders()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldParseMatchField.
    @Test
    void shouldParseMatchField() {
        String raw =
                "{\"sequences\":[{\"name\":\"mass-assignment-confirm\",\"requests\":["
                        + "{\"method\":\"POST\",\"url\":\"https://api.example.com/register\","
                        + "\"body\":\"{}\",\"extract\":{},\"match\":{}},"
                        + "{\"method\":\"POST\",\"url\":\"https://api.example.com/login\","
                        + "\"body\":\"{}\",\"extract\":{\"auth_token\":\"auth_token\"},\"match\":{}},"
                        + "{\"method\":\"GET\",\"url\":\"https://api.example.com/users/1\","
                        + "\"headers\":{\"Authorization\":\"Bearer {{auth_token}}\"},"
                        + "\"extract\":{},\"match\":{\"admin\":true,\"data.role\":\"admin\"}}"
                        + "]}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.getRejected()).isEmpty();
        RequestSequence seq = result.getSequences().get(0);
        assertThat(seq.getRequests()).hasSize(3);

        assertThat(seq.getRequests().get(0).getMatch()).isEmpty();
        assertThat(seq.getRequests().get(1).getMatch()).isEmpty();
        assertThat(seq.getRequests().get(2).getMatch())
                .containsEntry("admin", "true")
                .containsEntry("data.role", "admin");
    }

    // Chức năng: Kiểm tra điều kiện shouldParseMatchStatusAndMatchHeaders.
    @Test
    void shouldParseMatchStatusAndMatchHeaders() {
        String raw =
                "{\"requests\":[{"
                        + "\"method\":\"GET\",\"url\":\"https://api.example.com/admin\","
                        + "\"extract\":{},\"match\":{},"
                        + "\"match_status\":200,"
                        + "\"match_headers\":{\"Content-Type\":\"application/json\",\"X-Debug\":\"true\"}"
                        + "}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.getRejected()).isEmpty();
        HttpRequestSpec spec = result.getSequences().get(0).getRequests().get(0);
        assertThat(spec.getMatchStatus()).isEqualTo(200);
        assertThat(spec.getMatchHeaders())
                .containsEntry("Content-Type", "application/json")
                .containsEntry("X-Debug", "true");
        assertThat(spec.hasMatchCriteria()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldParseStringMatchStatus.
    @Test
    void shouldParseStringMatchStatus() {
        String raw =
                "{\"requests\":[{"
                        + "\"method\":\"GET\",\"url\":\"https://api.example.com/admin\","
                        + "\"extract\":{},\"match_status\":\"403\""
                        + "}]}";

        ImportResult result = parser.parse(raw);

        HttpRequestSpec spec = result.getSequences().get(0).getRequests().get(0);
        assertThat(spec.getMatchStatus()).isEqualTo(403);
    }

    // Chức năng: Kiểm tra điều kiện shouldIgnoreInvalidMatchStatus.
    @Test
    void shouldIgnoreInvalidMatchStatus() {
        String raw =
                "{\"requests\":[{"
                        + "\"method\":\"GET\",\"url\":\"https://api.example.com/admin\","
                        + "\"extract\":{},\"match_status\":\"forbidden\""
                        + "}]}";

        ImportResult result = parser.parse(raw);

        HttpRequestSpec spec = result.getSequences().get(0).getRequests().get(0);
        assertThat(spec.getMatchStatus()).isNull();
    }

    // Chức năng: Kiểm tra điều kiện shouldDefaultMatchStatusAndHeadersWhenMissing.
    @Test
    void shouldDefaultMatchStatusAndHeadersWhenMissing() {
        String raw = "[{\"method\":\"GET\",\"url\":\"https://api.example.com/ping\"}]";

        ImportResult result = parser.parse(raw);

        HttpRequestSpec spec = result.getSequences().get(0).getRequests().get(0);
        assertThat(spec.getMatchStatus()).isNull();
        assertThat(spec.getMatchHeaders()).isEmpty();
        assertThat(spec.hasMatchCriteria()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldKeepBodyWhenBodyIsAJsonObject.
    @Test
    void shouldKeepBodyWhenBodyIsAJsonObject() {
        String raw =
                "{\"sequences\":[{\"name\":\"login\",\"requests\":[{"
                        + "\"method\":\"POST\",\"url\":\"http://localhost:5002/users/v1/login\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},"
                        + "\"body\":{\"username\":\"testuser\",\"password\":\"P@ssw0rd!\"},"
                        + "\"extract\":{\"auth_token\":\"auth_token\"}}]}]}";

        ImportResult result = parser.parse(raw);

        assertThat(result.getRejected()).isEmpty();
        String body = result.getSequences().get(0).getRequests().get(0).getBody();
        assertThat(body).isNotBlank();
        assertThat(body).contains("\"username\":\"testuser\"", "\"password\":\"P@ssw0rd!\"");
    }

    // Chức năng: Kiểm tra điều kiện shouldCacheLoginTokenWhenLoginSucceeds.
    @Test
    void shouldCacheLoginTokenWhenLoginSucceeds() {
        String raw =
                "{\"sequences\":["
                        + "{\"name\":\"register-test-user\",\"requests\":[{"
                        + "\"method\":\"POST\",\"url\":\"http://localhost:5002/users/v1/register\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},"
                        + "\"body\":{\"email\":\"testuser@example.com\",\"username\":\"testuser\",\"password\":\"P@ssw0rd!\"},"
                        + "\"extract\":{}}]},"
                        + "{\"name\":\"login-and-get-token\",\"requests\":[{"
                        + "\"method\":\"POST\",\"url\":\"http://localhost:5002/users/v1/login\","
                        + "\"headers\":{\"Content-Type\":\"application/json\"},"
                        + "\"body\":{\"username\":\"testuser\",\"password\":\"P@ssw0rd!\"},"
                        + "\"extract\":{\"auth_token\":\"auth_token\"}}]}"
                        + "]}";

        ImportResult result = parser.parse(raw);
        assertThat(result.getRejected()).isEmpty();
        assertThat(result.getSequences()).hasSize(2);

        RequestSequence register = result.getSequences().get(0);
        RequestSequence login = result.getSequences().get(1);

        String registerBody = register.getRequests().get(0).getBody();
        String loginBody = login.getRequests().get(0).getBody();

        assertThat(registerBody).isNotBlank().contains("\"password\":\"P@ssw0rd!\"");
        assertThat(loginBody).isNotBlank().contains("\"password\":\"P@ssw0rd!\"");

        RequestCache cache = new RequestCache();
        cache.extractFromResponse(
                "{\"message\":\"user created\"}", register.getRequests().get(0).getExtract());
        cache.extractFromResponse(
                "{\"auth_token\":\"tok-abc-123\",\"status\":\"success\"}",
                login.getRequests().get(0).getExtract());

        assertThat(cache.get("auth_token")).isEqualTo("tok-abc-123");

        HttpRequestSpec me = new HttpRequestSpec();
        me.setMethod("GET");
        me.setUrl("http://localhost:5002/users/v1/me");
        me.setBody("");
        var meHeaders = new LinkedHashMap<String, String>();
        meHeaders.put("Authorization", "Bearer {{auth_token}}");
        me.setHeaders(meHeaders);

        me.resolvePlaceholders(cache.entries());

        assertThat(me.getHeaders().get("Authorization")).isEqualTo("Bearer tok-abc-123");
        assertThat(me.getUnresolvedPlaceholders()).isEmpty();
    }

    private static final String BASE = "http://localhost:5002";

    // Chức năng: Kiểm tra điều kiện shouldResolveRelativeUrlAgainstBase.
    @Test
    void shouldResolveRelativeUrlAgainstBase() {
        String raw = "{\"requests\":[{\"method\":\"GET\",\"url\":\"/api/Service/{id}\"}]}";

        ImportResult result = parser.parse(raw, BASE);

        assertThat(result.totalRequestCount()).isEqualTo(1);
        assertThat(result.getSequences().get(0).getRequests().get(0).getUrl())
                .isEqualTo("http://localhost:5002/api/Service/{{id}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotDuplicateBasePath.
    @Test
    void shouldNotDuplicateBasePath() {
        String raw = "[{\"method\":\"GET\",\"url\":\"/api/Toggle\"}]";

        ImportResult result = parser.parse(raw, "http://localhost:5002/api");

        assertThat(result.getSequences().get(0).getRequests().get(0).getUrl())
                .isEqualTo("http://localhost:5002/api/Toggle");
    }

    // Chức năng: Kiểm tra điều kiện shouldAcceptAlternativeKeyNames.
    @Test
    void shouldAcceptAlternativeKeyNames() {
        String raw =
                "{\"scenarios\":[{\"title\":\"s1\",\"steps\":["
                        + "{\"http_method\":\"post\",\"endpoint\":\"/api/User/auth\","
                        + "\"payload\":{\"name\":\"a\"},\"save\":{\"tok\":\"token\"}}]}]}";

        ImportResult result = parser.parse(raw, BASE);

        assertThat(result.getRejected()).isEmpty();
        RequestSequence seq = result.getSequences().get(0);
        assertThat(seq.getName()).isEqualTo("s1");
        HttpRequestSpec spec = seq.getRequests().get(0);
        assertThat(spec.getMethod()).isEqualTo("POST");
        assertThat(spec.getBody()).isEqualTo("{\"name\":\"a\"}");
        assertThat(spec.getExtract()).containsEntry("tok", "token");
    }

    // Chức năng: Kiểm tra điều kiện shouldRecoverTruncatedJson.
    @Test
    void shouldRecoverTruncatedJson() {
        String raw =
                "{\"sequences\":[{\"name\":\"a\",\"requests\":["
                        + "{\"method\":\"GET\",\"url\":\"http://h/x\"},"
                        + "{\"method\":\"POST\",\"url\":\"http://h/y\",\"body\":\"{\\\"na";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isEqualTo(1);
        assertThat(result.getSequences().get(0).getRequests().get(0).getUrl())
                .isEqualTo("http://h/x");
    }

    // Chức năng: Kiểm tra điều kiện shouldTolerateCommentsTrailingCommasAndProse.
    @Test
    void shouldTolerateCommentsTrailingCommasAndProse() {
        String raw =
                "Here is the plan {not json}:\n```json\n{\"requests\":[\n"
                        + "// login\n{\"method\":\"GET\",\"url\":\"http://h/x\",},\n]}\n```\nDone.";

        ImportResult result = parser.parse(raw);

        assertThat(result.totalRequestCount()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldSkipThinkBlocksAndNormalizePlaceholders.
    @Test
    void shouldSkipThinkBlocksAndNormalizePlaceholders() {
        String raw =
                "<think>{\"x\":1}</think>[{\"method\":\"GET\",\"url\":\"http://h/u/${id}\","
                        + "\"headers\":[{\"name\":\"Authorization\",\"value\":\"Bearer {{ tok }}\"}]}]";

        ImportResult result = parser.parse(raw);

        HttpRequestSpec spec = result.getSequences().get(0).getRequests().get(0);
        assertThat(spec.getUrl()).isEqualTo("http://h/u/{{id}}");
        assertThat(spec.getHeaders()).containsEntry("Authorization", "Bearer {{tok}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldParseSingleRequestObjectAndSplitMergedMethodUrl.
    @Test
    void shouldParseSingleRequestObjectAndSplitMergedMethodUrl() {
        String raw = "{\"method\":\"DELETE /api/User/3\"}";

        ImportResult result = parser.parse(raw, BASE);

        assertThat(result.getSequences().get(0).getRequests().get(0).toString())
                .isEqualTo("DELETE http://localhost:5002/api/User/3");
    }
}
