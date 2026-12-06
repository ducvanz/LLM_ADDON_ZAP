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

import java.util.Map;
import org.junit.jupiter.api.Test;

class ResponseMatcherTest {

    // Chức năng: Kiểm tra điều kiện shouldConfirmWhenAllExpectedValuesMatch.
    @Test
    void shouldConfirmWhenAllExpectedValuesMatch() {
        String response = "{\"id\": 1, \"admin\": true, \"role\": \"admin\"}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response, Map.of("admin", "true"), "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
        assertThat(report.getActual()).containsEntry("admin", "true");
    }

    // Chức năng: Kiểm tra điều kiện shouldConfirmNestedFieldWithDotPath.
    @Test
    void shouldConfirmNestedFieldWithDotPath() {
        String response = "{\"data\": {\"admin\": true}}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response, Map.of("data.admin", "true"), "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
        assertThat(report.getActual()).containsEntry("data.admin", "true");
    }

    // Chức năng: Kiểm tra điều kiện shouldConfirmNumericAndStringValues.
    @Test
    void shouldConfirmNumericAndStringValues() {
        String response = "{\"price\": 0, \"role\": \"admin\"}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response,
                        Map.of("price", "0", "role", "admin"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenValueDiffers.
    @Test
    void shouldNotConfirmWhenValueDiffers() {
        String response = "{\"admin\": false}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response, Map.of("admin", "true"), "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
        assertThat(report.getActual()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenFieldIsMissing.
    @Test
    void shouldNotConfirmWhenFieldIsMissing() {
        String response = "{\"id\": 1}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response, Map.of("admin", "true"), "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenOnlySomeExpectedValuesMatch.
    @Test
    void shouldNotConfirmWhenOnlySomeExpectedValuesMatch() {
        String response = "{\"admin\": true, \"role\": \"user\"}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response,
                        Map.of("admin", "true", "role", "admin"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
        assertThat(report.getActual()).containsEntry("admin", "true");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWithEmptyOrNullMatch.
    @Test
    void shouldNotConfirmWithEmptyOrNullMatch() {
        assertThat(
                        ResponseMatcher.evaluate(
                                        "{\"admin\": true}", Map.of(), "seq", "GET https://api/x")
                                .isConfirmed())
                .isFalse();
        assertThat(
                        ResponseMatcher.evaluate(
                                        "{\"admin\": true}", null, "seq", "GET https://api/x")
                                .isConfirmed())
                .isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenResponseIsNotJsonOrBlank.
    @Test
    void shouldNotConfirmWhenResponseIsNotJsonOrBlank() {
        assertThat(
                        ResponseMatcher.evaluate(
                                        "not json at all",
                                        Map.of("admin", "true"),
                                        "seq",
                                        "GET https://api/x")
                                .isConfirmed())
                .isFalse();
        assertThat(
                        ResponseMatcher.evaluate(
                                        null, Map.of("admin", "true"), "seq", "GET https://api/x")
                                .isConfirmed())
                .isFalse();
        assertThat(
                        ResponseMatcher.evaluate(
                                        "  ", Map.of("admin", "true"), "seq", "GET https://api/x")
                                .isConfirmed())
                .isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenPathIsNestedInsideNonObject.
    @Test
    void shouldNotConfirmWhenPathIsNestedInsideNonObject() {
        String response = "{\"data\": [1, 2, 3]}";

        MatchReport report =
                ResponseMatcher.evaluate(
                        response, Map.of("data.admin", "true"), "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldConfirmWhenOnlyStatusMatches.
    @Test
    void shouldConfirmWhenOnlyStatusMatches() {
        MatchReport report =
                ResponseMatcher.evaluate(
                        "not json at all",
                        200,
                        Map.of(),
                        Map.of(),
                        200,
                        null,
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
        assertThat(report.getExpectedStatus()).isEqualTo(200);
        assertThat(report.getActualStatus()).isEqualTo(200);
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenStatusDiffers.
    @Test
    void shouldNotConfirmWhenStatusDiffers() {
        MatchReport report =
                ResponseMatcher.evaluate(
                        "anything", 403, Map.of(), Map.of(), 200, null, "seq", "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldConfirmWhenOnlyHeadersMatch.
    @Test
    void shouldConfirmWhenOnlyHeadersMatch() {
        Map<String, String> actualHeaders = Map.of("content-type", "application/json");
        MatchReport report =
                ResponseMatcher.evaluate(
                        "no json body",
                        200,
                        actualHeaders,
                        Map.of(),
                        null,
                        Map.of("Content-Type", "application/json"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
        assertThat(report.getActualHeaders()).containsEntry("Content-Type", "application/json");
    }

    // Chức năng: Kiểm tra điều kiện shouldCompareHeaderNamesAndValuesCaseInsensitively.
    @Test
    void shouldCompareHeaderNamesAndValuesCaseInsensitively() {
        Map<String, String> actualHeaders = Map.of("x-api-key", "SecretValue");
        MatchReport report =
                ResponseMatcher.evaluate(
                        null,
                        200,
                        actualHeaders,
                        Map.of(),
                        null,
                        Map.of("X-API-Key", "secretvalue"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenHeaderIsMissing.
    @Test
    void shouldNotConfirmWhenHeaderIsMissing() {
        MatchReport report =
                ResponseMatcher.evaluate(
                        null,
                        200,
                        Map.of("content-type", "application/json"),
                        Map.of(),
                        null,
                        Map.of("X-Debug", "true"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenHeaderValueDiffers.
    @Test
    void shouldNotConfirmWhenHeaderValueDiffers() {
        Map<String, String> actualHeaders = Map.of("x-debug", "false");
        MatchReport report =
                ResponseMatcher.evaluate(
                        null,
                        200,
                        actualHeaders,
                        Map.of(),
                        null,
                        Map.of("X-Debug", "true"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldConfirmWhenAllCriteriaMatch.
    @Test
    void shouldConfirmWhenAllCriteriaMatch() {
        Map<String, String> actualHeaders = Map.of("content-type", "application/json");
        MatchReport report =
                ResponseMatcher.evaluate(
                        "{\"admin\": true}",
                        200,
                        actualHeaders,
                        Map.of("admin", "true"),
                        200,
                        Map.of("Content-Type", "application/json"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isTrue();
        assertThat(report.getActual()).containsEntry("admin", "true");
        assertThat(report.getActualHeaders()).containsEntry("Content-Type", "application/json");
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenOnlyOneCombinedCriterionFails.
    @Test
    void shouldNotConfirmWhenOnlyOneCombinedCriterionFails() {
        Map<String, String> actualHeaders = Map.of("content-type", "text/plain");
        MatchReport report =
                ResponseMatcher.evaluate(
                        "{\"admin\": true}",
                        200,
                        actualHeaders,
                        Map.of("admin", "true"),
                        200,
                        Map.of("Content-Type", "application/json"),
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotConfirmWhenNoCriterionDeclared.
    @Test
    void shouldNotConfirmWhenNoCriterionDeclared() {
        MatchReport report =
                ResponseMatcher.evaluate(
                        "{\"admin\": true}",
                        200,
                        Map.of(),
                        Map.of(),
                        null,
                        null,
                        "seq",
                        "GET https://api/x");

        assertThat(report.isConfirmed()).isFalse();
    }
}
