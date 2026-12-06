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
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;

class HttpRequestSpecTest {

    // Chức năng: Kiểm tra điều kiện shouldResolvePlaceholdersInUrl.
    @Test
    void shouldResolvePlaceholdersInUrl() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/users/{{userId}}/posts/{{postId}}");

        Map<String, String> values = Map.of("userId", "42", "postId", "7");
        spec.resolvePlaceholders(values);

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/users/42/posts/7");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolvePlaceholdersInBody.
    @Test
    void shouldResolvePlaceholdersInBody() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("POST");
        spec.setUrl("https://api.example.com/data");
        spec.setBody("{\"token\": \"{{token}}\", \"name\": \"{{name}}\"}");

        Map<String, String> values = Map.of("token", "abc123", "name", "test");
        spec.resolvePlaceholders(values);

        assertThat(spec.getBody()).isEqualTo("{\"token\": \"abc123\", \"name\": \"test\"}");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolvePlaceholdersInHeaders.
    @Test
    void shouldResolvePlaceholdersInHeaders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/data");

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer {{token}}");
        headers.put("X-Request-Id", "{{requestId}}");
        spec.setHeaders(headers);

        Map<String, String> values = Map.of("token", "xyz", "requestId", "req-001");
        spec.resolvePlaceholders(values);

        assertThat(spec.getHeaders().get("Authorization")).isEqualTo("Bearer xyz");
        assertThat(spec.getHeaders().get("X-Request-Id")).isEqualTo("req-001");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveMixedPlaceholders.
    @Test
    void shouldResolveMixedPlaceholders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("PUT");
        spec.setUrl("https://api.example.com/{{resource}}/{{id}}");
        spec.setBody("{\"value\": \"{{token}}\"}");

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer {{token}}");
        spec.setHeaders(headers);

        Map<String, String> values = Map.of("resource", "items", "id", "99", "token", "mytoken");
        spec.resolvePlaceholders(values);

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/items/99");
        assertThat(spec.getBody()).isEqualTo("{\"value\": \"mytoken\"}");
        assertThat(spec.getHeaders().get("Authorization")).isEqualTo("Bearer mytoken");
    }

    // Chức năng: Kiểm tra điều kiện shouldLeaveUnresolvedPlaceholders.
    @Test
    void shouldLeaveUnresolvedPlaceholders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/{{known}}/{{unknown}}");

        Map<String, String> values = Map.of("known", "resolved");
        spec.resolvePlaceholders(values);

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/resolved/{{unknown}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleNullValues.
    @Test
    void shouldHandleNullValues() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/{{token}}");

        spec.resolvePlaceholders(null);

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/{{token}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleEmptyValues.
    @Test
    void shouldHandleEmptyValues() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/{{token}}");

        spec.resolvePlaceholders(Map.of());

        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/{{token}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldReportUnresolvedPlaceholders.
    @Test
    void shouldReportUnresolvedPlaceholders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("POST");
        spec.setUrl("https://api.example.com/{{resource}}/{{id}}");
        spec.setBody("{\"token\": \"{{auth_token}}\"}");

        var headers = new java.util.LinkedHashMap<String, String>();
        headers.put("Authorization", "Bearer {{token}}");
        spec.setHeaders(headers);

        Map<String, String> values = Map.of("resource", "items");
        spec.resolvePlaceholders(values);

        var unresolved = spec.getUnresolvedPlaceholders();
        assertThat(unresolved).contains("id", "auth_token", "token");
    }

    // Chức năng: Kiểm tra điều kiện shouldHaveEmptyUnresolvedWhenAllResolved.
    @Test
    void shouldHaveEmptyUnresolvedWhenAllResolved() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/{{id}}");

        spec.resolvePlaceholders(Map.of("id", "42"));

        assertThat(spec.getUnresolvedPlaceholders()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotHaveMatchCriteriaByDefault.
    @Test
    void shouldNotHaveMatchCriteriaByDefault() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/ping");

        assertThat(spec.hasMatchCriteria()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldDetectMatchCriteriaForBody.
    @Test
    void shouldDetectMatchCriteriaForBody() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMatch(Map.of("admin", "true"));

        assertThat(spec.hasMatchCriteria()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldDetectMatchCriteriaForStatus.
    @Test
    void shouldDetectMatchCriteriaForStatus() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMatchStatus(200);

        assertThat(spec.hasMatchCriteria()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldDetectMatchCriteriaForHeaders.
    @Test
    void shouldDetectMatchCriteriaForHeaders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMatchHeaders(Map.of("Content-Type", "application/json"));

        assertThat(spec.hasMatchCriteria()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldValidateUrlWithPlaceholder.
    @Test
    void shouldValidateUrlWithPlaceholder() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/users/{{userId}}");

        assertThat(spec.isValid()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldValidateUrlWithPlaceholderAtStart.
    @Test
    void shouldValidateUrlWithPlaceholderAtStart() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("{{baseUrl}}/api/users");

        assertThat(spec.isValid()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldValidateUrlWithMultiplePlaceholders.
    @Test
    void shouldValidateUrlWithMultiplePlaceholders() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("POST");
        spec.setUrl("https://{{host}}/api/{{version}}/users/{{userId}}");

        assertThat(spec.isValid()).isTrue();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectInvalidUrlEvenWithPlaceholder.
    @Test
    void shouldRejectInvalidUrlEvenWithPlaceholder() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("ftp://invalid.com/{{path}}");

        assertThat(spec.isValid()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectUrlWithoutSchemeEvenWithPlaceholder.
    @Test
    void shouldRejectUrlWithoutSchemeEvenWithPlaceholder() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("example.com/{{path}}");

        assertThat(spec.isValid()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectInvalidUrl.
    @Test
    void shouldRejectInvalidUrl() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("not-a-valid-url");

        assertThat(spec.isValid()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldRejectEmptyUrl.
    @Test
    void shouldRejectEmptyUrl() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("");

        assertThat(spec.isValid()).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldValidateValidUrlWithoutPlaceholder.
    @Test
    void shouldValidateValidUrlWithoutPlaceholder() {
        HttpRequestSpec spec = new HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/users/42");

        assertThat(spec.isValid()).isTrue();
    }
}
