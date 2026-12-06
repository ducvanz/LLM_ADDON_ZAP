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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RequestCacheTest {

    // Chức năng: Kiểm tra điều kiện shouldStoreAndRetrieveValues.
    @Test
    void shouldStoreAndRetrieveValues() {
        RequestCache cache = new RequestCache();

        cache.put("token", "abc123");

        assertThat(cache.get("token")).isEqualTo("abc123");
        assertThat(cache.containsKey("token")).isTrue();
        assertThat(cache.size()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldOverwriteExistingKey.
    @Test
    void shouldOverwriteExistingKey() {
        RequestCache cache = new RequestCache();

        cache.put("token", "old");
        cache.put("token", "new");

        assertThat(cache.get("token")).isEqualTo("new");
        assertThat(cache.size()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldResolvePlaceholdersInString.
    @Test
    void shouldResolvePlaceholdersInString() {
        RequestCache cache = new RequestCache();
        cache.put("token", "abc123");
        cache.put("userId", "42");

        assertThat(cache.resolve("Bearer {{token}}")).isEqualTo("Bearer abc123");
        assertThat(cache.resolve("/users/{{userId}}/profile")).isEqualTo("/users/42/profile");
        assertThat(cache.resolve("{{token}}-{{userId}}")).isEqualTo("abc123-42");
    }

    // Chức năng: Kiểm tra điều kiện shouldLeaveUnresolvedPlaceholdersAsIs.
    @Test
    void shouldLeaveUnresolvedPlaceholdersAsIs() {
        RequestCache cache = new RequestCache();
        cache.put("token", "abc123");

        assertThat(cache.resolve("{{token}}/{{unknown}}")).isEqualTo("abc123/{{unknown}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleNullAndBlankInput.
    @Test
    void shouldHandleNullAndBlankInput() {
        RequestCache cache = new RequestCache();

        assertThat(cache.resolve(null)).isNull();
        assertThat(cache.resolve("")).isEqualTo("");
        assertThat(cache.resolve("  ")).isEqualTo("  ");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractFromJsonObjectResponse.
    @Test
    void shouldExtractFromJsonObjectResponse() {
        RequestCache cache = new RequestCache();
        String response = "{\"token\": \"xyz789\", \"id\": 123, \"active\": true}";

        cache.extractFromResponse(response);

        assertThat(cache.get("token")).isEqualTo("xyz789");
        assertThat(cache.get("id")).isEqualTo("123");
        assertThat(cache.get("active")).isEqualTo("true");
        assertThat(cache.size()).isEqualTo(3);
    }

    // Chức năng: Kiểm tra điều kiện shouldNotExtractNestedObjects.
    @Test
    void shouldNotExtractNestedObjects() {
        RequestCache cache = new RequestCache();
        String response =
                "{\"token\": \"xyz\", \"user\": {\"name\": \"test\"}, \"tags\": [\"a\", \"b\"]}";

        cache.extractFromResponse(response);

        assertThat(cache.get("token")).isEqualTo("xyz");
        assertThat(cache.containsKey("user")).isFalse();
        assertThat(cache.containsKey("tags")).isFalse();
        assertThat(cache.size()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleInvalidJsonGracefully.
    @Test
    void shouldHandleInvalidJsonGracefully() {
        RequestCache cache = new RequestCache();

        cache.extractFromResponse("not json at all");
        cache.extractFromResponse(null);
        cache.extractFromResponse("");

        assertThat(cache.size()).isZero();
    }

    // Chức năng: Kiểm tra điều kiện shouldClearCache.
    @Test
    void shouldClearCache() {
        RequestCache cache = new RequestCache();
        cache.put("token", "abc");

        cache.clear();

        assertThat(cache.size()).isZero();
        assertThat(cache.containsKey("token")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnUnmodifiableEntries.
    @Test
    void shouldReturnUnmodifiableEntries() {
        RequestCache cache = new RequestCache();
        cache.put("key", "value");

        Map<String, String> entries = cache.entries();

        assertThat(entries).containsEntry("key", "value");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> entries.put("new", "val"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    // Chức năng: Kiểm tra điều kiện shouldSimulateFullWorkflowWithExtract.
    @Test
    void shouldSimulateFullWorkflowWithExtract() {
        RequestCache cache = new RequestCache();

        // Step 1: Login returns token, extract with alias
        String loginResponse = "{\"token\": \"secret-token-abc\"}";
        Map<String, String> loginExtract = Map.of("auth_token", "token");
        cache.extractFromResponse(loginResponse, loginExtract);

        // Step 2: Use alias in next request
        String url = "/api/users/{{auth_token}}/data";
        String resolved = cache.resolve(url);
        assertThat(resolved).isEqualTo("/api/users/secret-token-abc/data");

        // Step 3: Create resource returns id, extract with alias
        String createResponse = "{\"id\": 999, \"name\": \"resource\"}";
        Map<String, String> createExtract = Map.of("resource_id", "id");
        cache.extractFromResponse(createResponse, createExtract);

        // Step 4: Use both aliases
        String body = "{\"auth\": \"{{auth_token}}\", \"resourceId\": \"{{resource_id}}\"}";
        String resolvedBody = cache.resolve(body);
        assertThat(resolvedBody)
                .isEqualTo("{\"auth\": \"secret-token-abc\", \"resourceId\": \"999\"}");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractWithAliasMapping.
    @Test
    void shouldExtractWithAliasMapping() {
        RequestCache cache = new RequestCache();
        String response = "{\"token\": \"xyz789\", \"id\": 123}";

        Map<String, String> extractMapping = Map.of("auth_token", "token", "user_id", "id");
        cache.extractFromResponse(response, extractMapping);

        assertThat(cache.get("auth_token")).isEqualTo("xyz789");
        assertThat(cache.get("user_id")).isEqualTo("123");
        assertThat(cache.containsKey("token")).isFalse();
        assertThat(cache.containsKey("id")).isFalse();
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveAliasedPlaceholders.
    @Test
    void shouldResolveAliasedPlaceholders() {
        RequestCache cache = new RequestCache();
        String response = "{\"token\": \"secret-abc\"}";

        Map<String, String> extractMapping = Map.of("userA_token", "token");
        cache.extractFromResponse(response, extractMapping);

        String url = "/api/users/{{userA_token}}/data";
        String resolved = cache.resolve(url);
        assertThat(resolved).isEqualTo("/api/users/secret-abc/data");
    }

    // Chức năng: Kiểm tra điều kiện shouldOnlyExtractMappedFieldsWhenMappingProvided.
    @Test
    void shouldOnlyExtractMappedFieldsWhenMappingProvided() {
        RequestCache cache = new RequestCache();
        String response = "{\"token\": \"xyz\", \"id\": 42, \"role\": \"admin\"}";

        Map<String, String> extractMapping = Map.of("auth_token", "token");
        cache.extractFromResponse(response, extractMapping);

        assertThat(cache.get("auth_token")).isEqualTo("xyz");
        assertThat(cache.containsKey("id")).isFalse();
        assertThat(cache.containsKey("role")).isFalse();
        assertThat(cache.size()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractNestedJsonPathFromResponse.
    @Test
    void shouldExtractNestedJsonPathFromResponse() {
        RequestCache cache = new RequestCache();
        String response =
                "{\"data\": {\"token\": \"nested-secret\", \"id\": 77}, \"status\": \"ok\"}";

        Map<String, String> extractMapping =
                Map.of("nested_token", "data.token", "nested_id", "data.id");
        cache.extractFromResponse(response, extractMapping);

        assertThat(cache.get("nested_token")).isEqualTo("nested-secret");
        assertThat(cache.get("nested_id")).isEqualTo("77");
        assertThat(cache.containsKey("status")).isFalse();
        assertThat(cache.size()).isEqualTo(2);
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleNullExtractMapping.
    @Test
    void shouldHandleNullExtractMapping() {
        RequestCache cache = new RequestCache();
        String response = "{\"token\": \"xyz\"}";

        cache.extractFromResponse(response, null);

        assertThat(cache.get("token")).isEqualTo("xyz");
    }

    // Chức năng: Kiểm tra điều kiện shouldUseAliasAsKeyAndResponseFieldAsValue.
    @Test
    void shouldUseAliasAsKeyAndResponseFieldAsValue() {
        RequestCache cache = new RequestCache();
        String response = "{\"auth_token\": \"A\"}";

        Map<String, String> extractMapping = Map.of("tokenA", "auth_token");
        cache.extractFromResponse(response, extractMapping);

        assertThat(cache.get("tokenA")).isEqualTo("A");
        assertThat(cache.containsKey("auth_token")).isFalse();
        assertThat(cache.size()).isEqualTo(1);
    }

    // Chức năng: Kiểm tra điều kiện shouldSimulateFullWorkflowWithExtractAliases.
    @Test
    void shouldSimulateFullWorkflowWithExtractAliases() {
        RequestCache cache = new RequestCache();

        // Step 1: Login returns token, extract with alias
        String loginResponse = "{\"token\": \"secret-token-abc\"}";
        Map<String, String> loginExtract = Map.of("auth_token", "token");
        cache.extractFromResponse(loginResponse, loginExtract);

        // Step 2: Use alias in next request
        String url = "/api/users/{{auth_token}}/data";
        String resolved = cache.resolve(url);
        assertThat(resolved).isEqualTo("/api/users/secret-token-abc/data");

        // Step 3: Create resource returns id, extract with alias
        String createResponse = "{\"id\": 999, \"name\": \"resource\"}";
        Map<String, String> createExtract = Map.of("resource_id", "id");
        cache.extractFromResponse(createResponse, createExtract);

        // Step 4: Use both aliases
        String body = "{\"auth\": \"{{auth_token}}\", \"resourceId\": \"{{resource_id}}\"}";
        String resolvedBody = cache.resolve(body);
        assertThat(resolvedBody)
                .isEqualTo("{\"auth\": \"secret-token-abc\", \"resourceId\": \"999\"}");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolvePlaceholdersInUrlAndHeadersBeforeSendingToZap.
    @Test
    void shouldResolvePlaceholdersInUrlAndHeadersBeforeSendingToZap() {
        RequestCache cache = new RequestCache();

        // Step 1: Login returns access_token and refresh_token
        String loginResponse =
                "{\"access_token\": \"acc-123-xyz\", \"refresh_token\": \"ref-456-abc\", \"user_id\": 789}";
        Map<String, String> loginExtract =
                Map.of(
                        "access_token", "access_token",
                        "refresh_token", "refresh_token",
                        "user_id", "user_id");
        cache.extractFromResponse(loginResponse, loginExtract);

        // Step 2: Request with placeholders in URL, headers, and body
        String urlWithPlaceholders =
                "https://api.example.com/users/{{user_id}}/posts?token={{access_token}}";
        String resolvedUrl = cache.resolve(urlWithPlaceholders);
        assertThat(resolvedUrl)
                .isEqualTo("https://api.example.com/users/789/posts?token=acc-123-xyz");

        // Step 3: Verify headers resolution
        String authHeader = "Bearer {{access_token}}";
        String resolvedAuthHeader = cache.resolve(authHeader);
        assertThat(resolvedAuthHeader).isEqualTo("Bearer acc-123-xyz");

        String customHeader = "X-Refresh-Token: {{refresh_token}}";
        String resolvedCustomHeader = cache.resolve(customHeader);
        assertThat(resolvedCustomHeader).isEqualTo("X-Refresh-Token: ref-456-abc");

        // Step 4: Verify body resolution
        String bodyWithPlaceholders =
                "{\"userId\": \"{{user_id}}\", \"token\": \"{{access_token}}\"}";
        String resolvedBody = cache.resolve(bodyWithPlaceholders);
        assertThat(resolvedBody).isEqualTo("{\"userId\": \"789\", \"token\": \"acc-123-xyz\"}");

        // Step 5: Simulate HttpRequestSpec usage (as done in HistoryImporter)
        org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec spec =
                new org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/users/{{user_id}}/posts");
        java.util.Map<String, String> headers = new java.util.LinkedHashMap<>();
        headers.put("Authorization", "Bearer {{access_token}}");
        headers.put("X-User-ID", "{{user_id}}");
        spec.setHeaders(headers);
        spec.setBody("{\"token\": \"{{access_token}}\"}");

        // Before sending to ZAP, resolve all placeholders
        spec.resolvePlaceholders(cache.entries());

        // Verify all placeholders resolved
        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/users/789/posts");
        assertThat(spec.getHeaders().get("Authorization")).isEqualTo("Bearer acc-123-xyz");
        assertThat(spec.getHeaders().get("X-User-ID")).isEqualTo("789");
        assertThat(spec.getBody()).isEqualTo("{\"token\": \"acc-123-xyz\"}");

        // Verify no unresolved placeholders remain
        assertThat(spec.getUnresolvedPlaceholders()).isEmpty();
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleMultipleSequentialRequestsWithCachePropagation.
    @Test
    void shouldHandleMultipleSequentialRequestsWithCachePropagation() {
        RequestCache cache = new RequestCache();

        // Request 1: Register user A
        String registerResponseA = "{\"user_id\": 100, \"auth_token\": \"token-A-111\"}";
        cache.extractFromResponse(
                registerResponseA, Map.of("userA_id", "user_id", "userA_token", "auth_token"));

        // Request 2: Register user B
        String registerResponseB = "{\"user_id\": 200, \"auth_token\": \"token-B-222\"}";
        cache.extractFromResponse(
                registerResponseB, Map.of("userB_id", "user_id", "userB_token", "auth_token"));

        // Request 3: User A creates a resource (uses userA_token in header)
        String createResourceUrl = "https://api.example.com/resources";
        String resolvedCreateUrl = cache.resolve(createResourceUrl);
        assertThat(resolvedCreateUrl).isEqualTo("https://api.example.com/resources");

        String authHeaderA = "Bearer {{userA_token}}";
        String resolvedAuthHeaderA = cache.resolve(authHeaderA);
        assertThat(resolvedAuthHeaderA).isEqualTo("Bearer token-A-111");

        // Request 4: Extract resource ID from creation response
        String createResponse = "{\"resource_id\": 555, \"owner_id\": 100}";
        cache.extractFromResponse(createResponse, Map.of("resource_id", "resource_id"));

        // Request 5: User B attempts to access User A's resource (BOLA test)
        // Uses userB_token for auth but resource_id from User A's resource
        String accessUrl = "https://api.example.com/resources/{{resource_id}}";
        String resolvedAccessUrl = cache.resolve(accessUrl);
        assertThat(resolvedAccessUrl).isEqualTo("https://api.example.com/resources/555");

        String authHeaderB = "Bearer {{userB_token}}";
        String resolvedAuthHeaderB = cache.resolve(authHeaderB);
        assertThat(resolvedAuthHeaderB).isEqualTo("Bearer token-B-222");

        // Verify cache contains all expected keys
        assertThat(cache.entries())
                .containsKeys("userA_id", "userA_token", "userB_id", "userB_token", "resource_id");
        assertThat(cache.size()).isEqualTo(5);
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveNestedJsonPathsInCache.
    @Test
    void shouldResolveNestedJsonPathsInCache() {
        RequestCache cache = new RequestCache();

        // Response with nested structure
        String response =
                "{\"data\": {\"user\": {\"id\": 999, \"token\": \"nested-token-xyz\"}}, \"status\": \"ok\"}";
        Map<String, String> extractMapping =
                Map.of(
                        "user_id", "data.user.id",
                        "auth_token", "data.user.token");
        cache.extractFromResponse(response, extractMapping);

        // Use in URL
        String url = "https://api.example.com/users/{{user_id}}/profile";
        String resolvedUrl = cache.resolve(url);
        assertThat(resolvedUrl).isEqualTo("https://api.example.com/users/999/profile");

        // Use in header
        String authHeader = "Authorization: Bearer {{auth_token}}";
        String resolvedHeader = cache.resolve(authHeader);
        assertThat(resolvedHeader).isEqualTo("Authorization: Bearer nested-token-xyz");

        // Verify cache entries
        assertThat(cache.get("user_id")).isEqualTo("999");
        assertThat(cache.get("auth_token")).isEqualTo("nested-token-xyz");
    }

    // Chức năng: Kiểm tra điều kiện shouldSkipRequestWhenPlaceholdersUnresolved.
    @Test
    void shouldSkipRequestWhenPlaceholdersUnresolved() {
        RequestCache cache = new RequestCache();
        cache.put("known_token", "abc123");

        // Simulate a request with both resolved and unresolved placeholders
        org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec spec =
                new org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec();
        spec.setMethod("GET");
        spec.setUrl("https://api.example.com/{{known_token}}/{{unknown_token}}");

        spec.resolvePlaceholders(cache.entries());

        // Should have unresolved placeholder
        java.util.List<String> unresolved = spec.getUnresolvedPlaceholders();
        assertThat(unresolved).containsExactly("unknown_token");

        // The URL should have known_token resolved but unknown_token left as-is
        assertThat(spec.getUrl()).isEqualTo("https://api.example.com/abc123/{{unknown_token}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldHandleEmptyPlaceholdersGracefully.
    @Test
    void shouldHandleEmptyPlaceholdersGracefully() {
        RequestCache cache = new RequestCache();
        cache.put("token", "abc123");

        // Empty placeholder {{}} should not match pattern and be left as-is
        String input = "https://api.example.com/{{}}/{{token}}";
        String resolved = cache.resolve(input);

        // {{}} doesn't match the pattern (requires at least one valid char), so it stays
        // {{token}} gets resolved
        assertThat(resolved).isEqualTo("https://api.example.com/{{}}/abc123");
    }

    // Chức năng: Kiểm tra điều kiện shouldExtractPlainTextTokenBody.
    @Test
    void shouldExtractPlainTextTokenBody() {
        RequestCache cache = new RequestCache();

        cache.extractFromResponse("eyJhbGciOi.abc.def", Map.of("user_token", "token"));

        assertThat(cache.get("user_token")).isEqualTo("eyJhbGciOi.abc.def");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveCaseInsensitiveAndNestedGuesses.
    @Test
    void shouldResolveCaseInsensitiveAndNestedGuesses() {
        RequestCache cache = new RequestCache();

        cache.extractFromResponse(
                "{\"data\":{\"AccessToken\":\"t1\"}}", Map.of("tok", "accessToken"));

        assertThat(cache.get("tok")).isEqualTo("t1");
    }

    // Chức năng: Kiểm tra điều kiện shouldResolveArrayElementPaths.
    @Test
    void shouldResolveArrayElementPaths() {
        RequestCache cache = new RequestCache();
        String body = "[{\"id\":1,\"name\":\"a\"},{\"id\":7,\"name\":\"b\"}]";

        cache.extractFromResponse(body, Map.of("last_id", "[-1].id", "first_id", "[0].id"));

        assertThat(cache.get("last_id")).isEqualTo("7");
        assertThat(cache.get("first_id")).isEqualTo("1");
    }

    // Chức năng: Kiểm tra điều kiện shouldTryPathAlternativesInOrder.
    @Test
    void shouldTryPathAlternativesInOrder() {
        RequestCache cache = new RequestCache();

        cache.extractFromResponse(
                "{\"jwt\":\"j1\"}", Map.of("auth_token", "token|access_token|jwt"));

        assertThat(cache.get("auth_token")).isEqualTo("j1");
    }

    // ------------------------------------------------------------------
    // Cleared once a scenario finishes, so a later, unrelated scenario can never resolve a
    // placeholder to a value this one extracted (even under the same alias name).
    // ------------------------------------------------------------------

    // Chức năng: Kiểm tra điều kiện shouldRemoveASeededValueSoAFailedRefreshLeavesItUnresolved.
    @Test
    void shouldRemoveASeededValueSoAFailedRefreshLeavesItUnresolved() {
        RequestCache cache = new RequestCache();
        cache.put("auth_token", "seeded-user-token");

        // A scenario's own login targets the same alias: it is removed before the login is sent,
        // and the login response does not contain a token.
        cache.remove("auth_token");
        cache.extractFromResponse(
                "{\"message\":\"bad credentials\"}", Map.of("auth_token", "token"));

        assertThat(cache.containsKey("auth_token")).isFalse();
        assertThat(cache.resolve("Bearer {{auth_token}}")).isEqualTo("Bearer {{auth_token}}");
    }

    // Chức năng: Kiểm tra điều kiện shouldDiscardAllValuesAndPendingAliasesWhenASequenceFinishes.
    @Test
    void shouldDiscardAllValuesAndPendingAliasesWhenASequenceFinishes() {
        RequestCache cache = new RequestCache();
        cache.put("id", "1");
        cache.put("auth_token", "abc123");
        cache.registerPendingMappings(unresolvedSequence("leftover_id"));

        cache.clearAfterSequence();

        assertThat(cache.get("id")).isNull();
        assertThat(cache.get("auth_token")).isNull();
        assertThat(cache.containsKey("id")).isFalse();
        assertThat(cache.getPendingAliases()).isEmpty();
        assertThat(cache.size()).isZero();
    }

    // Chức năng: Kiểm tra điều kiện shouldNotNotifyTheLiveMonitorObserverWhenASequenceFinishes.
    @Test
    void shouldNotNotifyTheLiveMonitorObserverWhenASequenceFinishes() {
        List<Map<String, String>> snapshots = new ArrayList<>();
        RequestCache cache = new RequestCache(snapshots::add);
        cache.put("id", "1");
        int snapshotsBeforeClear = snapshots.size();

        cache.clearAfterSequence();

        // Unlike clear(), this must not publish an (empty) snapshot: the live monitor should keep
        // showing this scenario's final cache state instead of it being blanked the moment the
        // scenario ends.
        assertThat(snapshots).hasSize(snapshotsBeforeClear);
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test unresolvedSequence.
    private static org.zaproxy.addon.llmscan.parser.model.RequestSequence unresolvedSequence(
            String extractAlias) {
        org.zaproxy.addon.llmscan.parser.model.RequestSequence sequence =
                new org.zaproxy.addon.llmscan.parser.model.RequestSequence();
        org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec request =
                new org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec();
        request.setMethod("GET");
        request.setUrl("http://target/resource");
        request.setExtract(Map.of(extractAlias, "id"));
        sequence.getRequests().add(request);
        return sequence;
    }
}
