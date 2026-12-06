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
import java.util.Set;
import org.zaproxy.addon.llmscan.PromptTemplates;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.confirm.ScanKnowledge;
import org.zaproxy.addon.llmscan.parser.BolaModel;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * BOLA only: what the next attack round should know about this one, shared by the dialog and the
 * API. Records which object operations of the spec the round's scenarios verified (their request
 * with a "matching"), and returns memo lines with the operations still untested and the reasons the
 * round's findings were not proven.
 */
public final class BolaRoundFacts {

    private BolaRoundFacts() {}

    /**
     * The object operations this attack call should target, one per scenario: untested ones in
     * {@link BolaModel#rankedObjectOperations()} order, restricted to the batch's paths, cycling
     * through the list once everything has been tried. Empty when the spec gives none.
     */
    public static String focus(
            ScanKnowledge knowledge, Set<String> tested, String batchApis, int round, int count) {
        BolaModel model = knowledge == null ? null : knowledge.bolaModel();
        if (model == null) {
            return "";
        }
        List<String> ranked =
                model.rankedObjectOperations().stream()
                        .filter(op -> batchApis.contains(op.substring(op.indexOf(' ') + 1)))
                        .toList();
        if (ranked.isEmpty()) {
            return "";
        }
        List<String> chosen = new ArrayList<>();
        ranked.stream().filter(op -> !tested.contains(op)).limit(count).forEach(chosen::add);
        for (int i = 0; chosen.size() < Math.min(count, ranked.size()); i++) {
            String op = ranked.get((round - 1 + i) % ranked.size());
            if (!chosen.contains(op)) {
                chosen.add(op);
            }
        }
        StringBuilder sb =
                new StringBuilder("\nBOLA TARGETS FOR THIS RESPONSE (one scenario each):");
        for (int i = 0; i < chosen.size(); i++) {
            sb.append("\n- scenario ").append(i + 1).append(": ").append(chosen.get(i));
        }
        sb.append(
                "\nBuild each scenario around its target: user A creates or owns the object that"
                        + " the target addresses, user B (a different account) sends the target"
                        + " request for A's object as the final step with the \"matching\".");
        return sb.toString();
    }

    /**
     * @param tested accumulates "METHOD /path/{param}" across rounds (updated in place)
     */
    public static String build(
            List<RequestSequence> sequences,
            ScanKnowledge knowledge,
            Set<String> tested,
            List<MatchReport> reports) {
        BolaModel model = knowledge == null ? null : knowledge.bolaModel();
        if (model == null) {
            return "";
        }
        for (RequestSequence sequence : sequences) {
            for (HttpRequestSpec spec : sequence.getRequests()) {
                if (spec.hasMatchCriteria()) {
                    String op = model.operationOf(spec.getMethod(), spec.getUrl());
                    if (op != null) {
                        tested.add(op);
                    }
                }
            }
        }
        return PromptTemplates.bolaMemoFacts(
                model.untestedObjectOperations(tested), new ArrayList<>(reports));
    }
}
