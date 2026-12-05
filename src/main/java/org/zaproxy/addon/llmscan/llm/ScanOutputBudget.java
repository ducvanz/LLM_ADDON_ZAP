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
package org.zaproxy.addon.llmscan.llm;

import org.zaproxy.addon.llmscan.parser.model.ImportResult;

/** Keeps generated scenario count bounded by the completion token budget. */
public final class ScanOutputBudget {
    /**
     * Output budget per attack call; allows (2500 - 500) / 1000 = 2 scenarios per call. Kept
     * conservative because some providers (e.g. Groq free tier, 8000 tokens/minute) count the
     * reserved output tokens toward the request budget, so input + this must stay under the limit
     * or the call fails with HTTP 413. See {@code ApiTagChunker.MAX_PROMPT_TOKENS}.
     */
    public static final int ATTACK_MAX_OUTPUT_TOKENS = 2500;

    /** Attack iterations per tag batch, shared by the API and the UI dialog. */
    public static final int ATTACK_ROUNDS = 4;

    /**
     * Total LLM calls the whole scan may spend repairing failed baseline sequences. Repairs on
     * large specs used to burn the per-minute token quota before the attack rounds started.
     */
    public static final int BASELINE_REPAIR_CALLS = 2;

    /** Upper bound on spec-derived Mass Assignment probes (no LLM tokens, but real requests). */
    public static final int DETERMINISTIC_PROBES = 12;

    private static final int JSON_AND_PROMPT_TAIL_RESERVE = 500;
    private static final int ESTIMATED_TOKENS_PER_SCENARIO = 1000;

    private ScanOutputBudget() {}

    public static int maxScenarios(int maxOutputTokens) {
        return Math.max(
                1,
                (maxOutputTokens - JSON_AND_PROMPT_TAIL_RESERVE) / ESTIMATED_TOKENS_PER_SCENARIO);
    }

    /** Drops parsed extras defensively if the model ignores its stated scenario limit. */
    public static int enforceScenarioLimit(ImportResult result, int maxOutputTokens) {
        int limit = maxScenarios(maxOutputTokens);
        int dropped = Math.max(0, result.getSequences().size() - limit);
        while (result.getSequences().size() > limit) {
            result.getSequences().remove(result.getSequences().size() - 1);
        }
        if (dropped > 0) {
            result.getRejected()
                    .add(
                            "Output scenario limit: dropped "
                                    + dropped
                                    + " scenario(s); maximum for "
                                    + maxOutputTokens
                                    + " output tokens is "
                                    + limit
                                    + ".");
        }
        return dropped;
    }
}
