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

    /**
     * BOLA only: completion limit sent to the provider for an attack call. Reasoning models (e.g.
     * gpt-oss) spend part of the completion limit on hidden reasoning, and at 2500 the scenario
     * JSON was cut off before its verification step in most rounds. The scenario count asked for
     * stays derived from {@link #ATTACK_MAX_OUTPUT_TOKENS}; only the headroom grows. Groq counts
     * the prompt plus a capped reservation toward its per-minute limit, so this does not cause HTTP
     * 413 for prompts within {@code ApiTagChunker.MAX_PROMPT_TOKENS}.
     */
    public static final int BOLA_ATTACK_COMPLETION_LIMIT = 6000;

    // Chức năng: Xử lý bước attackCompletionLimit trong lớp ScanOutputBudget.
    /** Completion limit for an attack call of the given vulnerability type. */
    public static int attackCompletionLimit(boolean bola) {
        return bola ? BOLA_ATTACK_COMPLETION_LIMIT : ATTACK_MAX_OUTPUT_TOKENS;
    }

    /** Attack iterations per tag batch, shared by the API and the UI dialog. */
    public static final int ATTACK_ROUNDS = 4;

    /**
     * Total LLM calls the whole scan may spend repairing failed baseline sequences. Repairs on
     * large specs used to burn the per-minute token quota before the attack rounds started.
     */
    public static final int BASELINE_REPAIR_CALLS = 2;

    /** Upper bound on spec-derived Mass Assignment probes (no LLM tokens, but real requests). */
    public static final int DETERMINISTIC_PROBES = 30;

    private static final int JSON_AND_PROMPT_TAIL_RESERVE = 500;
    private static final int ESTIMATED_TOKENS_PER_SCENARIO = 1000;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private ScanOutputBudget() {}

    // Chức năng: Xử lý bước maxScenarios trong lớp ScanOutputBudget.
    public static int maxScenarios(int maxOutputTokens) {
        return Math.max(
                1,
                (maxOutputTokens - JSON_AND_PROMPT_TAIL_RESERVE) / ESTIMATED_TOKENS_PER_SCENARIO);
    }

    // Chức năng: Xử lý bước enforceScenarioLimit trong lớp ScanOutputBudget.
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
