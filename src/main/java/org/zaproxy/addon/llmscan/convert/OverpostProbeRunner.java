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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.ScanOutputBudget;
import org.zaproxy.addon.llmscan.parser.MassAssignmentPlanner;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Runs the spec-derived over-posting probes of {@link MassAssignmentPlanner} through ZAP before the
 * LLM rounds, so common cases such as an undocumented admin flag are tested even if the LLM never
 * proposes them. Shared by the dialog and the API so both follow the same pipeline.
 */
public final class OverpostProbeRunner {

    /** What the probes did: requests sent, scenarios run and a memo fact for later LLM rounds. */
    public record Outcome(int requests, List<RequestSequence> sequences, String memoFacts) {}

    private OverpostProbeRunner() {}

    /**
     * @param control may be null (API runs cannot be paused or stopped)
     * @param cacheObserver receives (scenario name, cache entries) for the live monitor
     * @param log receives progress lines
     */
    public static Outcome run(
            String extractedApis,
            String targetUrl,
            BaselineProbe probe,
            LlmClient client,
            List<MatchReport> confirmations,
            int timeoutSeconds,
            ScanControl control,
            BiConsumer<String, Map<String, String>> cacheObserver,
            Consumer<String> log) {
        String suffix = Integer.toString(ThreadLocalRandom.current().nextInt(100_000, 999_999));
        List<RequestSequence> probes =
                MassAssignmentPlanner.plan(
                        extractedApis,
                        targetUrl,
                        suffix,
                        probe.isAuthenticated(),
                        ScanOutputBudget.DETERMINISTIC_PROBES);
        if (probes.isEmpty()) {
            return new Outcome(0, List.of(), "");
        }
        log.accept(
                "[llmscan] Deterministic over-posting probes planned from the spec: "
                        + probes.size());
        int before = confirmations.size();
        int requests = 0;
        List<RequestSequence> executed = new ArrayList<>();
        for (RequestSequence sequence : probes) {
            if (control != null && !control.awaitIfRunning()) {
                break;
            }
            executed.add(sequence);
            requests +=
                    HistoryImporter.runSequence(
                            sequence,
                            probe.newCache(
                                    entries -> cacheObserver.accept(sequence.getName(), entries)),
                            confirmations,
                            VulnerabilityType.MASS_ASSIGNMENT,
                            client,
                            timeoutSeconds,
                            new ArrayList<>(),
                            false,
                            probe.knowledge(),
                            control);
        }
        long confirmed =
                confirmations.subList(before, confirmations.size()).stream()
                        .filter(MatchReport::isConfirmed)
                        .count();
        String facts =
                // Must keep the "key=value" shape that PromptTemplates.updateMemo lets through.
                "tag=deterministic-overpost, scenarios="
                        + executed.size()
                        + ", confirmed="
                        + confirmed
                        + ", alreadyRan="
                        + String.join(
                                "|", executed.stream().map(RequestSequence::getName).toList());
        return new Outcome(requests, executed, facts);
    }
}
