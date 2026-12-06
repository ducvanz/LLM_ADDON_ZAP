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

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.PromptTemplates;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.ScanOutputBudget;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.llm.ScanOutputBudget;
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

class ApiTagChunkerTest {
    @Test
    void chunksOnlyContainOperationsFromTheirOwnTag() {
        String apis =
                """
                [
                  {"method":"POST","path":"/api/login","tags":["users"],"requestBody":{"fields":[{"name":"username"},{"name":"password"}]}},
                  {"method":"POST","path":"/api/register","tags":["users"],"requestBody":{"fields":[{"name":"username"},{"name":"password"}]}},
                  {"method":"GET","path":"/books","tags":["books"]},
                  {"method":"PATCH","path":"/admin/users/{id}","tags":["admin"]}
                ]
                """;
        Map<String, String> chunks = ApiTagChunker.chunk(apis);

        assertThat(chunks).containsKeys("users", "books", "admin");
        assertThat(chunks.get("users"))
                .contains("/api/login", "username", "password", "/api/register");
        assertThat(chunks.get("books"))
                .contains("/books")
                .doesNotContain("/api/login", "/api/register", "/admin/users");
        assertThat(chunks.get("admin")).contains("/admin/users").doesNotContain("/books");
        assertThat(ApiTagChunker.describeAuthApis(apis)).contains("/api/login", "/api/register");
    }

    @Test
    void vampiBooksChunkGetsExactAuthOperationsFromMemo() throws Exception {
        String spec =
                java.nio.file.Files.readString(
                        java.nio.file.Path.of("simulator/openapi_vampi.json"));
        String extracted = new OpenApiExtractor().extract(spec);
        Map<String, String> chunks = ApiTagChunker.chunk(extracted);

        assertThat(chunks).containsKeys("users", "books");
        assertThat(chunks.get("books"))
                .contains("/books/v1")
                .doesNotContain("/users/v1/register", "/users/v1/login");
        String authMemo = ApiTagChunker.describeAuthApis(extracted);
        assertThat(authMemo)
                .contains(
                        "/users/v1/register",
                        "username",
                        "password",
                        "/users/v1/login",
                        "auth_token")
                .contains("Authorization: Bearer {{auth_token}}");
        String memoWithSession =
                "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                        + authMemo
                        + "\nPRE-AUTHENTICATED SESSION: {{auth_token}} available in cache.";
        String reusableMemo = ApiTagChunker.memoForBatch(memoWithSession, chunks.get("books"));
        assertThat(reusableMemo)
                .contains("/users/v1/login", "Authorization: Bearer {{auth_token}}", "AUTH STATE")
                .doesNotContain("llmscan_", "LlmScan#");
        String prompt =
                PromptTemplates.buildAttackRoundPrompt(
                        org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType.BOLA,
                        chunks.get("books"),
                        "http://localhost:5002",
                        "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                                + authMemo,
                        1,
                        3,
                        1200);
        assertThat(prompt)
                .contains("/books/v1", "/users/v1/login", "Authorization: Bearer {{auth_token}}")
                .doesNotContain("/users/v1/_debug", "/users/v1/{username}/password");
        String batchMemo = ApiTagChunker.memoForBatch(authMemo, chunks.get("books"));
        assertThat(batchMemo)
                .contains("/users/v1/login", "Authorization: Bearer {{auth_token}}", "AUTH STATE")
                .doesNotContain("/users/v1/_debug");
        String reconPrompt =
                PromptTemplates.buildReconnaissancePrompt(
                        chunks.get("books"), "http://localhost:5002", authMemo);
        String repairPrompt =
                PromptTemplates.buildReconnaissanceRepairPrompt(
                        chunks.get("books"), "http://localhost:5002", "repair-book", authMemo);
        assertThat(reconPrompt)
                .contains("/books/v1", "/users/v1/login", "Authorization: Bearer {{auth_token}}")
                .doesNotContain("/users/v1/_debug");
        assertThat(repairPrompt)
                .contains("/books/v1", "/users/v1/login", "Authorization: Bearer {{auth_token}}")
                .doesNotContain("/users/v1/_debug");
    }

    @Test
    void untaggedOperationsHaveFallbackChunkAndMemoKeepsOnlyUsefulAuthFacts() {
        assertThat(ApiTagChunker.chunk("[{\"method\":\"GET\",\"path\":\"/x\"}]"))
                .containsKey("untagged:/x");
        String marker =
                "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): ";
        String auth =
                marker
                        + "{\"path\":\"/auth/login\",\"requestBody\":{\"fields\":[...large exact schema...]}}";
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        String memo =
                PromptTemplates.updateMemo(
                        auth, "round=1, tag=users, scenarios=2, liveResults={secret}");
        assertThat(memo)
                .startsWith(auth)
                .contains("round=1, tag=users, scenarios=2")
                .doesNotContain("secret");
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        String memo = PromptTemplates.updateMemo(auth, "round=1, tag=users, scenarios=2, liveResults={secret}");
        assertThat(memo).startsWith(auth).contains("round=1, tag=users, scenarios=2").doesNotContain("secret");
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    @Test
    void authOperationsArePackedFirstAndBatchesStayWithinInputBudget() {
        String apis =
                "[{\"method\":\"GET\",\"path\":\"/public\",\"summary\":\"x\"},"
                        + "{\"method\":\"POST\",\"path\":\"/auth/login\",\"summary\":\"login\",\"requestBody\":{\"fields\":[]}},"
                        + "{\"method\":\"GET\",\"path\":\"/other\",\"summary\":\"x\"}]";
        Map<String, String> batches = ApiTagChunker.batch(apis);

        assertThat(batches.values().iterator().next()).contains("/auth/login");
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        // The whole point: batch JSON + the fixed system/user prompt text + the reserved output
        // must stay under the provider's combined token ceiling (see ApiTagChunker's
        // TOTAL_TOKEN_CEILING), not just under some arbitrary, hand-picked batch size.
        int fixedPromptChars =
                Math.max(
                        PromptTemplates.MASS_ASSIGNMENT_SYSTEM_PROMPT.length()
                                + PromptTemplates.MASS_ASSIGNMENT_USER_PROMPT_TEMPLATE.length(),
                        PromptTemplates.BOLA_SYSTEM_PROMPT.length()
                                + PromptTemplates.BOLA_USER_PROMPT_TEMPLATE.length());
        assertThat(batches.values())
                .allSatisfy(
                        batch -> {
                            int estimatedTokens = (fixedPromptChars + batch.length()) / 3;
                            assertThat(estimatedTokens + ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                    .as(
                                            "estimated prompt + reserved output tokens must stay"
                                                    + " under the 8000-token provider ceiling")
                                    .isLessThan(8000);
                        });
    }

    @Test
    void memoPlusBatchPlusFixedPromptTextStaysUnderTheProviderTokenCeilingEvenAtWorstCase() {
        // A pathologically large memo and a spec with many sizeable operations: the kind of input
        // that produced the real HTTP 413 "Request too large" this sizing was fixed for.
        StringBuilder apis = new StringBuilder("[");
        for (int i = 0; i < 60; i++) {
            apis.append(
                    "{\"method\":\"POST\",\"path\":\"/resource"
                            + i
                            + "\","
                            + "\"summary\":\"A reasonably descriptive summary for resource "
                            + i
                            + "\","
                            + "\"requestBody\":{\"fields\":[{\"path\":\"name\",\"type\":\"string\"},"
                            + "{\"path\":\"value\",\"type\":\"string\"}]}},");
        }
        apis.setLength(apis.length() - 1);
        apis.append("]");
        StringBuilder bigMemo = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            bigMemo.append("round=1, tag=resource").append(i).append(", confirmed=0\n\n");
        }

        Map<String, String> batches = ApiTagChunker.batch(apis.toString());
        int fixedPromptChars =
                Math.max(
                        PromptTemplates.MASS_ASSIGNMENT_SYSTEM_PROMPT.length()
                                + PromptTemplates.MASS_ASSIGNMENT_USER_PROMPT_TEMPLATE.length(),
                        PromptTemplates.BOLA_SYSTEM_PROMPT.length()
                                + PromptTemplates.BOLA_USER_PROMPT_TEMPLATE.length());

        for (String batch : batches.values()) {
            String memo = ApiTagChunker.memoForBatch(bigMemo.toString(), batch);
            int estimatedTokens = (fixedPromptChars + batch.length() + memo.length()) / 3;
            assertThat(estimatedTokens + ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                    .isLessThan(8000);
        }
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
        assertThat(batches.values())
                .allSatisfy(batch -> assertThat(batch.length()).isLessThanOrEqualTo(21600));
=======
<<<<<<< HEAD
        assertThat(batches.values())
                .allSatisfy(batch -> assertThat(batch.length()).isLessThanOrEqualTo(21600));
=======
        assertThat(batches.values()).allSatisfy(batch -> assertThat(batch.length()).isLessThanOrEqualTo(21600));
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    @Test
    void boundedBatchesPackUntaggedOperationsAndFilterProtectedOnesUntilAuthenticated() {
        String apis =
                "["
                        + "{\"method\":\"GET\",\"path\":\"/public/a\"},"
                        + "{\"method\":\"GET\",\"path\":\"/private/b\",\"auth\":[\"Bearer\"]},"
                        + "{\"method\":\"GET\",\"path\":\"/public/c\"}"
                        + "]";
        Map<String, String> batches = ApiTagChunker.batch(apis);

        assertThat(batches).hasSize(1);
        String unauthenticated =
                ApiTagChunker.filterProtectedOperations(batches.values().iterator().next(), false);
        assertThat(unauthenticated).contains("/public/a", "/public/c").doesNotContain("/private/b");
        assertThat(
                        ApiTagChunker.filterProtectedOperations(
                                batches.values().iterator().next(), true))
                .contains("/private/b");
    }
<<<<<<< HEAD

    @Test
    void authMemoKeepsLoginResponseSchemaOnlyForBola() throws Exception {
        String extracted =
                new OpenApiExtractor()
                        .extract(
                                java.nio.file.Files.readString(
                                        java.nio.file.Path.of("simulator/openapi_vampi.json")));

        String massAssignment = ApiTagChunker.describeAuthApis(extracted);
        String bola = ApiTagChunker.describeAuthApis(extracted, true);

        assertThat(massAssignment).isEqualTo(ApiTagChunker.describeAuthApis(extracted, false));
        assertThat(massAssignment).doesNotContain("responseBody").doesNotContain("never guess");
        assertThat(bola).contains("responseBody", "auth_token", "never guess");
    }
=======
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
