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
<<<<<<< HEAD
        // Empty sample arrays first (valid for any element type); if the API rejects the write with
        // a 400/422, the same probe is retried with one-element arrays (some APIs require them).
=======
<<<<<<< HEAD
        // Empty sample arrays first (valid for any element type); if the API rejects the write with
        // a 400/422, the same probe is retried with one-element arrays (some APIs require them).
=======
<<<<<<< HEAD
        // Empty sample arrays first (valid for any element type); if the API rejects the write with
        // a 400/422, the same probe is retried with one-element arrays (some APIs require them).
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        List<RequestSequence> probes =
                MassAssignmentPlanner.plan(
                        extractedApis,
                        targetUrl,
                        suffix,
                        probe.isAuthenticated(),
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                        ScanOutputBudget.DETERMINISTIC_PROBES,
                        false);
        Map<String, RequestSequence> filledVariants = new java.util.HashMap<>();
        MassAssignmentPlanner.plan(
                        extractedApis,
                        targetUrl,
                        suffix,
                        probe.isAuthenticated(),
                        ScanOutputBudget.DETERMINISTIC_PROBES,
                        true)
                .forEach(variant -> filledVariants.put(variant.getName(), variant));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
                        ScanOutputBudget.DETERMINISTIC_PROBES);
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            List<String> observations = new ArrayList<>();
            requests +=
                    runOne(
                            sequence,
                            observations,
                            probe,
                            client,
                            confirmations,
                            timeoutSeconds,
                            control,
                            cacheObserver);
            RequestSequence variant = filledVariants.get(sequence.getName());
            if (variant != null
                    && writeRejected(observations)
                    && !sameFirstBody(sequence, variant)
                    && !(control != null && !control.awaitIfRunning())) {
                log.accept(
                        "[llmscan] Probe write rejected (HTTP 400/422); retrying "
                                + sequence.getName()
                                + " with non-empty sample arrays.");
                executed.add(variant);
                requests +=
                        runOne(
                                variant,
                                new ArrayList<>(),
                                probe,
                                client,
                                confirmations,
                                timeoutSeconds,
                                control,
                                cacheObserver);
            }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    private static int runOne(
            RequestSequence sequence,
            List<String> observations,
            BaselineProbe probe,
            LlmClient client,
            List<MatchReport> confirmations,
            int timeoutSeconds,
            ScanControl control,
            BiConsumer<String, Map<String, String>> cacheObserver) {
        return HistoryImporter.runSequence(
                sequence,
                probe.newCache(entries -> cacheObserver.accept(sequence.getName(), entries)),
                confirmations,
                VulnerabilityType.MASS_ASSIGNMENT,
                client,
                timeoutSeconds,
                observations,
                false,
                probe.knowledge(),
                control);
    }

    private static final java.util.regex.Pattern REJECTED_WRITE =
            java.util.regex.Pattern.compile(
                    "(?s)^request=(POST|PUT|PATCH) .*responseStatus=(400|422)\\b.*");

    /** A write request of the probe was answered 400/422 (typically a rejected body shape). */
    static boolean writeRejected(List<String> observations) {
        return observations.stream().anyMatch(o -> REJECTED_WRITE.matcher(o).matches());
    }

    private static boolean sameFirstBody(RequestSequence a, RequestSequence b) {
        return java.util.Objects.equals(
                a.getRequests().get(0).getBody(), b.getRequests().get(0).getBody());
    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
}
