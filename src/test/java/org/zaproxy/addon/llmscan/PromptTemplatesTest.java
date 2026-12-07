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
package org.zaproxy.addon.llmscan;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;

class PromptTemplatesTest {

    private static final String AUTH =
            "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                    + "POST /auth/login";
    private static final String LIVE_FACTS =
            "LIVE API FACTS (from real responses, not the spec):\n"
                    + "- Property categories already injected so far: privilege/role x1.";

    // Chức năng: Kiểm tra điều kiện
    // shouldCarryTheLiveApiFactsBlockForwardInsteadOfDroppingItLikeFreeFormText.
    @Test
    void shouldCarryTheLiveApiFactsBlockForwardInsteadOfDroppingItLikeFreeFormText() {
        String memo = PromptTemplates.updateMemo("", "BASELINE LIVE OBSERVATIONS:\n" + LIVE_FACTS);

        assertThat(memo).contains(LIVE_FACTS);
        // The strict round=/tag=/... filter must not have let the free-form "BASELINE LIVE
        // OBSERVATIONS:" line itself through - only the marked block is special-cased.
        assertThat(memo).doesNotContain("BASELINE LIVE OBSERVATIONS");
    }

    // Chức năng: Kiểm tra điều kiện
    // shouldKeepTheLiveApiFactsBlockAcrossLaterRoundsEvenWithoutANewOne.
    @Test
    void shouldKeepTheLiveApiFactsBlockAcrossLaterRoundsEvenWithoutANewOne() {
        String memo = PromptTemplates.updateMemo("", "BASELINE LIVE OBSERVATIONS:\n" + LIVE_FACTS);

        String next =
                PromptTemplates.updateMemo(memo, "round=1, tag=users, scenarios=2, confirmed=0");

        assertThat(next).contains(LIVE_FACTS).contains("round=1, tag=users");
    }

    // Chức năng: Kiểm tra điều kiện shouldReplaceTheLiveApiFactsBlockWhenAFreshOneArrives.
    @Test
    void shouldReplaceTheLiveApiFactsBlockWhenAFreshOneArrives() {
        String memo = PromptTemplates.updateMemo("", "BASELINE LIVE OBSERVATIONS:\n" + LIVE_FACTS);
        String updatedFacts =
                "LIVE API FACTS (from real responses, not the spec):\n"
                        + "- Property categories already injected so far: privilege/role x1,"
                        + " financial values x1.";

        String next = PromptTemplates.updateMemo(memo, updatedFacts);

        assertThat(next).contains("financial values x1").doesNotContain("privilege/role x1.");
    }

    // Chức năng: Kiểm tra điều kiện shouldKeepBothAuthEndpointsAndLiveApiFactsTogether.
    @Test
    void shouldKeepBothAuthEndpointsAndLiveApiFactsTogether() {
        String memo = PromptTemplates.updateMemo(AUTH, LIVE_FACTS);

        assertThat(memo).startsWith(AUTH).contains(LIVE_FACTS);
    }

    // Chức năng: Kiểm tra điều kiện shouldStillFilterOrdinaryRoundFactsToTheCompactShapeOnly.
    @Test
    void shouldStillFilterOrdinaryRoundFactsToTheCompactShapeOnly() {
        String memo =
                PromptTemplates.updateMemo(
                        "",
                        "round=1, tag=users, scenarios=2, confirmed=0, liveResults={\"token\":\"secret\"}");

        assertThat(memo).contains("round=1, tag=users, scenarios=2, confirmed=0");
        assertThat(memo).doesNotContain("secret").doesNotContain("liveResults");
    }

    // Chức năng: Kiểm tra điều kiện shouldReturnEmptyForNoInput.
    @Test
    void shouldReturnEmptyForNoInput() {
        assertThat(PromptTemplates.updateMemo(null, null)).isEmpty();
        assertThat(PromptTemplates.updateMemo("", "")).isEmpty();
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test verifierAndPromptRulesAreBolaOnly.
    @Test
    void verifierAndPromptRulesAreBolaOnly() {
        assertThat(PromptTemplates.getVerifySystemPrompt(VulnerabilityType.MASS_ASSIGNMENT))
                .isEqualTo(PromptTemplates.VERIFY_SYSTEM_PROMPT)
                .doesNotContain("ANOTHER user's object");
        assertThat(PromptTemplates.getVerifySystemPrompt(VulnerabilityType.BOLA))
                .contains("ANOTHER user's object")
                .contains("Reply with ONLY one token");
        String api = "[{\"method\":\"POST\",\"path\":\"/login\",\"requestBody\":{\"fields\":[]}}]";
        assertThat(
                        PromptTemplates.buildVulnerabilityPrompt(
                                VulnerabilityType.MASS_ASSIGNMENT, api, "http://t"))
                .doesNotContain("<token field>");
        assertThat(PromptTemplates.MASS_ASSIGNMENT_SYSTEM_PROMPT)
                .doesNotContain("{{run_id}} (e.g. \"alice_");
        assertThat(PromptTemplates.BOLA_SYSTEM_PROMPT).contains("exact token field name");
    }

    // Chức năng: Kiểm tra hành vi được đặt tên bởi test
    // bolaVerifierRejectsChecksThatDescribeSecureBehaviour.
    @Test
    void bolaVerifierRejectsChecksThatDescribeSecureBehaviour() {
        assertThat(PromptTemplates.getVerifySystemPrompt(VulnerabilityType.BOLA))
                .contains("describes secure behaviour")
                .contains("still succeeds");
        assertThat(PromptTemplates.getVerifySystemPrompt(VulnerabilityType.MASS_ASSIGNMENT))
                .doesNotContain("still succeeds");
    }
}
