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

public final class ScanOutputBudget {
    public static final int ATTACK_MAX_OUTPUT_TOKENS = 2500;

    public static final int BOLA_ATTACK_COMPLETION_LIMIT = 6000;

    public static int attackCompletionLimit(boolean bola) {
        return bola ? BOLA_ATTACK_COMPLETION_LIMIT : ATTACK_MAX_OUTPUT_TOKENS;
    }

    public static final int ATTACK_ROUNDS = 4;

    public static final int BASELINE_REPAIR_CALLS = 2;

    public static final int DETERMINISTIC_PROBES = 30;

    private static final int JSON_AND_PROMPT_TAIL_RESERVE = 500;
    private static final int ESTIMATED_TOKENS_PER_SCENARIO = 1000;

    private ScanOutputBudget() {}

    public static int maxScenarios(int maxOutputTokens) {
        return Math.max(
                1,
                (maxOutputTokens - JSON_AND_PROMPT_TAIL_RESERVE) / ESTIMATED_TOKENS_PER_SCENARIO);
    }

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
