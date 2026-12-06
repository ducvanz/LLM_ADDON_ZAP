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

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
<<<<<<< HEAD
import java.util.Optional;
import java.util.Set;
=======
<<<<<<< HEAD
import java.util.Optional;
import java.util.Set;
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
<<<<<<< HEAD
import org.parosproxy.paros.network.HttpHeaderField;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.View;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanControl;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.zaproxy.addon.llmscan.alert.BolaAlert;
import org.zaproxy.addon.llmscan.alert.MassAssignmentAlert;
import org.zaproxy.addon.llmscan.confirm.EchoCheck;
import org.zaproxy.addon.llmscan.confirm.LlmVerifier;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.confirm.ResponseMatcher;
import org.zaproxy.addon.llmscan.confirm.ScanKnowledge;
import org.zaproxy.addon.llmscan.llm.LlmClient;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.alert.BolaAlert;
import org.zaproxy.addon.llmscan.alert.MassAssignmentAlert;
import org.zaproxy.addon.llmscan.confirm.LlmVerifier;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.confirm.ResponseMatcher;
import org.zaproxy.addon.llmscan.llm.LlmClient;
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Feeds the parsed, validated requests into ZAP so they show up in History / Sites Tree and become
 * available to Active Scan, the Requester, Fuzzer, etc - exactly like manually browsed traffic
 * would.
 *
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 * <p>Version mới: xác nhận lỗ hổng bằng LLM lần 2. Mỗi verification request mang chuỗi {@code
 * matching} mô tả cách match (do LLM lần 1 sinh ra, ví dụ "Kiểm tra tài khoản test1@gmail.com có
 * trạng thái admin=true"). Sau khi nhận response thực tế, hệ thống gọi LLM lần 2 với (matching +
 * response); LLM lần 2 chỉ trả về {@code true} hoặc {@code fail}. Toàn bộ raw text LLM (cả lần 1
 * lẫn lần 2) đều được in ra Output tab.
 *
 * <p>Legacy manual matching (map field -&gt; expected) vẫn được giữ làm fallback khi request không
 * có chuỗi matching, để tương thích ngược.
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
 * <p>Every request is sent via {@link HttpSender} to actually transmit it to the target server and
 * receive a response, then added to History / Sites Tree. Every request is tagged with its sequence
 * name so consecutive/related requests stay identifiable and groupable after import.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 */
public final class HistoryImporter {

    private static final Logger LOGGER = LogManager.getLogger(HistoryImporter.class);

    private HistoryImporter() {}

    /**
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
<<<<<<< HEAD
     * Imports a request sequence by executing each request sequentially, with a fresh cache per
     * sequence. Response data from earlier requests is available to later requests via {@code
     * {key}} placeholders.
=======
     * Imports a request sequence by actually sending each request to the target server, then adding
     * the request+response to ZAP History and Sites Tree.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
     *
     * @param sequence the sequence of requests to import
     * @return the number of requests successfully imported
     */
    public static int importSequence(RequestSequence sequence) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return importSequenceWithCache(sequence, new RequestCache());
    }

    /**
     * Imports a request sequence using the provided cache. Each request is resolved against the
     * cache before sending, and the response is extracted into the cache afterwards. This allows
     * cross-sequence data sharing when the same cache is reused across multiple sequences.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(RequestSequence sequence, RequestCache cache) {
        return importSequenceWithCache(sequence, cache, null, null);
    }

    /**
     * Imports a request sequence using the provided cache and additionally evaluates every request
     * that declares a criterion, appending a {@link MatchReport} for each. A report whose {@link
     * MatchReport#isConfirmed()} is {@code true} confirms the vulnerability.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @param confirmations if non-{@code null}, each evaluated match request is appended here
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(
            RequestSequence sequence, RequestCache cache, List<MatchReport> confirmations) {
        return importSequenceWithCache(sequence, cache, confirmations, null);
    }

    /**
     * Legacy overload (không có LLM verifier): request có chuỗi matching sẽ được báo là chưa xác
     * nhận được (cần verifier), request legacy vẫn match thủ công như cũ.
     */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType) {
        return importSequenceWithCache(sequence, cache, confirmations, vulnType, null, 90);
    }

    /**
     * Imports a request sequence using the provided cache and a rotating LLM client for 2nd-step
     * verification.
     *
     * <p>Khi request có chuỗi {@code matching} (version mới), hệ thống gọi LLM lần 2 qua {@code
     * verifyClient} (xoay vòng N API) để lấy verdict true/fail. Khi không có verifier, matching mới
     * không thể xác nhận và được ghi nhận là NOT CONFIRMED.
     *
     * @param sequence the sequence of requests to import
     * @param cache the shared cache to use for placeholder resolution and response extraction
     * @param confirmations if non-{@code null}, each evaluated match request is appended here
     * @param vulnType the vulnerability type being tested (may be {@code null})
     * @param verifyClient rotating LLM client for 2nd-step verify (may be {@code null})
     * @param verifyTimeoutSeconds timeout cho mỗi LLM verify call
     * @return the number of requests successfully imported
     */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return importSequenceWithCache(
                sequence, cache, confirmations, vulnType, verifyClient, verifyTimeoutSeconds, null);
    }

    /** Imports a sequence and optionally records bounded, redacted live observations. */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds,
            List<String> observations) {
        return importSequenceWithCache(
                sequence,
                cache,
                confirmations,
                vulnType,
                verifyClient,
                verifyTimeoutSeconds,
                observations,
                false);
    }

    /** Imports a sequence and stops at the first failed probe when requested. */
    public static int importSequenceWithCache(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds,
            List<String> observations,
            boolean stopOnProbeFailure) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return runSequence(
                sequence,
                cache,
                confirmations,
                vulnType,
                verifyClient,
                verifyTimeoutSeconds,
                observations,
                stopOnProbeFailure,
                null);
    }

    /**
     * Runs a sequence through ZAP. With a {@link ScanKnowledge}: ordinary scenarios ({@code
     * confirmations == null}) feed it what they learn about the live API; attack scenarios are
     * additionally checked by {@link EchoCheck} so a finding does not depend on how the LLM worded
     * its {@code matching}.
     */
    public static int runSequence(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds,
            List<String> observations,
            boolean stopOnProbeFailure,
            ScanKnowledge knowledge) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        return runSequence(
                sequence,
                cache,
                confirmations,
                vulnType,
                verifyClient,
                verifyTimeoutSeconds,
                observations,
                stopOnProbeFailure,
                knowledge,
                null);
    }

    public static int runSequence(
            RequestSequence sequence,
            RequestCache cache,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType,
            LlmClient verifyClient,
            int verifyTimeoutSeconds,
            List<String> observations,
            boolean stopOnProbeFailure,
            ScanKnowledge knowledge,
            ScanControl control) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        int imported = 0;
        int confirmationsBefore = confirmations == null ? 0 : confirmations.size();
        List<EchoCheck.Step> steps = new ArrayList<>();
        List<HttpMessage> stepMessages = new ArrayList<>();
        List<HistoryReference> stepRefs = new ArrayList<>();
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
        int imported = 0;
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Session session = Model.getSingleton().getSession();
        ExtensionHistory extHistory =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionHistory.class);

        HttpSender sender = null;
        try {
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            // Never pick up cookies from ZAP's shared HTTP state (another scenario's or the
            // browser's login): a scenario's credentials are only what it sends itself, the
            // pre-authenticated session headers, and cookies set within this same scenario.
            sender.setUseGlobalState(false);
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
<<<<<<< HEAD
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
=======
            sender =
                    new HttpSender(
                            Model.getSingleton().getOptionsParam().getConnectionParam(),
                            true,
                            HttpSender.MANUAL_REQUEST_INITIATOR);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        } catch (Exception e) {
            LOGGER.warn("Could not create HttpSender, requests will be added without response", e);
            output(
                    "[llmscan] Warning: Could not create HttpSender - requests will have no response");
        }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        Set<String> seededCredentials =
                ScenarioAuthGuard.credentialAliases(cache.entries().keySet());
        Map<String, String> isolated =
                ScenarioAliasIsolator.isolate(
                        sequence,
                        seededCredentials,
                        Optional.ofNullable(cache.get("run_id")).orElse(sequence.getName()));
        if (!isolated.isEmpty()) {
            output(
                    "[llmscan] Scenario "
                            + sequence.getName()
                            + ": own credential aliases kept apart from the shared session: "
                            + isolated);
        }
        if (confirmations != null) {
            String invalid =
<<<<<<< HEAD
                    ScenarioAuthGuard.invalidIdentityFlow(
                            sequence, cache.entries().keySet(), vulnType == VulnerabilityType.BOLA);
=======
                    ScenarioAuthGuard.invalidIdentityFlow(sequence, cache.entries().keySet());
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            if (invalid != null) {
                output(
                        "[llmscan] Skipped scenario "
                                + sequence.getName()
                                + " without sending anything: "
                                + invalid
                                + ".");
                if (knowledge != null) {
                    knowledge.recordScenarioRejected(sequence.getName(), invalid);
                }
                return 0;
            }
        }
        cache.registerPendingMappings(sequence);
        ScenarioAuthGuard authGuard = new ScenarioAuthGuard(cache.getSessionHeaders());

        Map<String, String> credentialHeaders = new LinkedHashMap<>();
        Set<String> sentProperties = new java.util.LinkedHashSet<>();
<<<<<<< HEAD
        BolaOwnership bolaOwnership = new BolaOwnership();
=======
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        int step = 0;
        for (HttpRequestSpec spec : sequence.getRequests()) {
            if (control != null && !control.awaitIfRunning()) break;
            step++;
            boolean loginStep = false;
            completeRegistrationBody(sequence, spec, knowledge, confirmations);
            String templateBody = spec.getBody();
            try {
                spec.resolvePlaceholders(cache.entries());
                loginStep = ScenarioAuthGuard.isLoginStep(spec);
                authGuard.recordSentBody(spec.getBody());
                if (loginStep) {
                    // The login must produce its own values: drop any older value under the same
                    // alias (e.g. the seeded auth_token) so a failed login leaves it unresolved.
                    spec.getExtract().keySet().forEach(cache::remove);
                }
                Map<String, String> injectedHeaders = authGuard.headersToInject(spec);
                injectSessionHeaders(spec, injectedHeaders);
                // Everything this scenario's own auth guard decided this request needed to be
                // treated as authenticated - not just headers whose NAME looks like a credential.
                // Some apps route on a plain, non-credential-looking marker header instead of (or
                // as well as) Authorization/Cookie (e.g. Flowise's "x-request-from: internal",
                // which switches its auth check from a public-API-key path to the UI's own cookie
                // session); missing it here would make corroboration's replayed requests silently
                // fall back to a different, unauthenticated code path and read as inconclusive.
                credentialHeaders.putAll(injectedHeaders);
                spec.getHeaders()
                        .forEach(
                                (name, value) -> {
                                    if (ScenarioAuthGuard.isCredentialHeader(name)) {
                                        credentialHeaders.put(name, value);
                                    }
                                });
                if (!"GET".equalsIgnoreCase(spec.getMethod())) {
                    sentProperties.addAll(AccountShape.fieldNames(spec.getBody()));
                }
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
        cache.registerPendingMappings(sequence);

        int step = 0;
        for (HttpRequestSpec spec : sequence.getRequests()) {
            if (control != null && !control.awaitIfRunning()) break;
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
            step++;
            try {
                spec.resolvePlaceholders(cache.entries());
                injectSessionHeaders(spec, cache.getSessionHeaders());
<<<<<<< HEAD
=======
=======
=======
<<<<<<< HEAD
        cache.registerPendingMappings(sequence);

=======
<<<<<<< HEAD
        cache.registerPendingMappings(sequence);

=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
        int step = 0;
        for (HttpRequestSpec spec : sequence.getRequests()) {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
            step++;
            try {
                spec.resolvePlaceholders(cache.entries());
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

                List<String> unresolved = spec.getUnresolvedPlaceholders();
                if (!unresolved.isEmpty()) {
                    LOGGER.warn(
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
<<<<<<< HEAD
                            "[{}] Unresolved placeholders: {} in {} {} - submitting unresolved request to ZAP for debugging",
=======
                            "[{}] Unresolved placeholders: {} in {} {} - SKIPPING request",
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            sequence.getName(),
                            unresolved,
                            spec.getMethod(),
                            spec.getUrl());
                    output(
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            "[llmscan] Unresolved placeholders "
                                    + unresolved
                                    + (stopOnProbeFailure
                                            ? " - stopping probe before send: "
                                            : " - submitting to ZAP as-is for debugging: ")
                                    + spec.getMethod()
                                    + " "
                                    + spec.getUrl());
                    if (stopOnProbeFailure) {
                        if (observations != null) {
                            observations.add(
                                    formatObservation(spec, 0, Map.of(), "")
                                            + "\nprobeFailure=unresolved placeholders "
                                            + unresolved);
                        }
                        break;
                    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
                            "[llmscan] Skipped (unresolved placeholders): "
                                    + unresolved
                                    + " in "
                                    + spec.getMethod()
                                    + " "
                                    + spec.getUrl());
                    continue;
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                }

                LOGGER.debug(
                        "[{}] {}/{} {} {}",
                        sequence.getName(),
                        step,
                        sequence.getRequests().size(),
                        spec.getMethod(),
                        spec.getUrl());
                output(
                        "[llmscan] Executing "
                                + sequence.getName()
                                + " step "
                                + step
                                + ": "
                                + spec.getMethod()
                                + " "
                                + spec.getUrl());

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                HttpMessage msg = HttpMessageFactory.toHttpMessage(spec);
                Map<String, String> cookiesBefore = Map.copyOf(cache.getCapturedCookies());

                if (sender != null) {
                    try {
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        for (HttpRequestSpec spec : sequence.getRequests()) {
            try {
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
                HttpMessage msg = HttpMessageFactory.toHttpMessage(spec);

                if (sender != null) {
                    try {
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                        RequestPacer.awaitPermit();
                        sender.sendAndReceive(msg, false);
                        if (msg.getResponseHeader() != null) {
                            cache.captureSetCookies(
                                    msg.getResponseHeader().getHeaderValues("Set-Cookie"));
                        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                        RequestPacer.awaitPermit();
                        sender.sendAndReceive(msg, false);
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                        String responseBody = readResponseBody(msg);
                        if (responseBody != null && !responseBody.isBlank()) {
                            List<String> deferredAliases =
                                    cache.extractFromResponse(responseBody, spec.getExtract());
                            if (!deferredAliases.isEmpty()) {
                                output(
                                        "[llmscan] Deferred extract resolved from this response: "
                                                + deferredAliases);
                            }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
                        sender.sendAndReceive(msg, false);
<<<<<<< HEAD
                        String responseBody = readResponseBody(msg);
                        if (responseBody != null && !responseBody.isBlank()) {
                            cache.extractFromResponse(responseBody, spec.getExtract());
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            LOGGER.debug(
                                    "[{}] Response cached, cache size: {}",
                                    sequence.getName(),
                                    cache.size());
                        } else {
                            LOGGER.warn(
                                    "[{}] Response body empty (header={}, bodyLen={}) for {} {}",
                                    sequence.getName(),
                                    msg.getResponseHeader() != null
                                            ? msg.getResponseHeader().toString()
                                            : "null-header",
                                    msg.getResponseBody() != null
                                            ? msg.getResponseBody().length()
                                            : -1,
                                    spec.getMethod(),
                                    spec.getUrl());
                        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                    } catch (Exception e) {
                        LOGGER.warn(
                                "Failed to send {} {}: {}",
                                spec.getMethod(),
                                spec.getUrl(),
                                e.getMessage());
                        output(
                                "[llmscan] Send FAILED: "
                                        + spec.getMethod()
                                        + " "
                                        + spec.getUrl()
                                        + " - "
                                        + e.getMessage());
                    }
                }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                // Snapshot response NGAY sau send để verify dùng đúng body UI thấy.
                String snapBody = readResponseBody(msg);
                int snapStatus = readStatusCode(msg);
                Map<String, String> snapHeaders = extractResponseHeaders(msg);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (observations != null) {
                    String observation = formatObservation(spec, snapStatus, snapHeaders, snapBody);
                    if (stopOnProbeFailure && (snapStatus < 200 || snapStatus >= 400)) {
                        observation += "\nprobeFailure=HTTP status " + snapStatus;
                    }
                    observations.add(observation);
                }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                LOGGER.debug(
                        "[{}] Snapshot for verify: status={} bodyLen={} headers={} for {}",
                        sequence.getName(),
                        snapStatus,
                        snapBody != null ? snapBody.length() : -1,
                        snapHeaders.size(),
                        spec.getMethod() + " " + spec.getUrl());

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (knowledge != null
                        && "GET".equalsIgnoreCase(spec.getMethod())
                        && (snapStatus == 401 || snapStatus == 403)
                        && unresolved.isEmpty()
                        && !authGuard.verificationBlocked()
                        && spec.getHeaders().keySet().stream()
                                .anyMatch(ScenarioAuthGuard::isCredentialHeader)) {
                    knowledge.recordDeniedRead(spec.getUrl());
                }
                if (loginStep) {
                    recordOwnLogin(
                            sequence,
                            spec,
                            snapStatus,
                            cache,
                            cookiesBefore,
                            authGuard,
                            seededCredentials);
                }
                if (snapStatus >= 200
                        && snapStatus < 300
                        && (loginStep || ScenarioAuthGuard.isRegistrationStep(spec))) {
                    authGuard.recordOwnAccountResponse(snapBody);
                }
                if ((loginStep || ScenarioAuthGuard.isRegistrationStep(spec))
                        && knowledge != null) {
                    knowledge.recordAccountStep(
                            loginStep ? "login" : "registration",
                            spec.getMethod(),
                            spec.getUrl(),
                            templateBody,
                            snapStatus,
                            snapBody,
                            cache.get("run_id"));
                }
                if (loginStep || ScenarioAuthGuard.isRegistrationStep(spec)) {
                    output(
                            "[llmscan] Scenario "
                                    + sequence.getName()
                                    + " own "
                                    + (loginStep ? "login" : "registration")
                                    + ": "
                                    + spec.getMethod()
                                    + " "
                                    + spec.getUrl()
                                    + " -> HTTP "
                                    + snapStatus);
                }

<<<<<<< HEAD
                // A BOLA finding is by definition a response about another account, so the
                // "belongs to a different account" guard (meant for Mass Assignment) is not used.
                String identityConflict =
                        spec.hasMatchCriteria() && vulnType != VulnerabilityType.BOLA
                                ? authGuard.identityConflict(snapBody)
                                : null;
                boolean bolaUnresolved =
                        vulnType == VulnerabilityType.BOLA
                                && spec.hasMatchCriteria()
                                && !unresolved.isEmpty();
=======
                String identityConflict =
                        spec.hasMatchCriteria() ? authGuard.identityConflict(snapBody) : null;
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                MatchReport report =
                        authGuard.verificationBlocked() && spec.hasMatchCriteria()
                                ? blockedReport(
                                        sequence, spec, authGuard.blockReason(), confirmations)
<<<<<<< HEAD
                                : bolaUnresolved
                                        ? blockedReport(
                                                sequence,
                                                spec,
                                                "the request still has unresolved placeholders "
                                                        + unresolved
                                                        + ", so the response says nothing about"
                                                        + " the intended object",
                                                confirmations)
                                        : identityConflict != null
                                                ? blockedReport(
                                                        sequence,
                                                        spec,
                                                        "Identity mismatch: " + identityConflict,
                                                        confirmations)
                                                : evaluateMatch(
                                                        spec,
                                                        sequence.getName(),
                                                        msg,
                                                        snapBody,
                                                        snapStatus,
                                                        snapHeaders,
                                                        confirmations,
                                                        verifyClient,
                                                        verifyTimeoutSeconds,
                                                        control,
                                                        vulnType);
=======
                                : identityConflict != null
                                        ? blockedReport(
                                                sequence,
                                                spec,
                                                "Identity mismatch: " + identityConflict,
                                                confirmations)
                                        : evaluateMatch(
                                                spec,
                                                sequence.getName(),
                                                msg,
                                                snapBody,
                                                snapStatus,
                                                snapHeaders,
                                                confirmations,
                                                verifyClient,
                                                verifyTimeoutSeconds,
                                                control);
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

                report =
                        downgradeUnprovenPrivilege(
                                report,
                                steps,
                                spec,
                                sentProperties,
                                credentialHeaders,
                                sender,
                                knowledge,
                                confirmations,
                                vulnType);

<<<<<<< HEAD
                report =
                        downgradeSameIdentity(
                                report,
                                spec,
                                snapStatus,
                                snapBody,
                                loginStep || ScenarioAuthGuard.isRegistrationStep(spec),
                                bolaOwnership,
                                confirmations,
                                vulnType);
                if (snapStatus >= 200
                        && snapStatus < 300
                        && !loginStep
                        && !ScenarioAuthGuard.isRegistrationStep(spec)
                        && ("POST".equalsIgnoreCase(spec.getMethod())
                                || "PUT".equalsIgnoreCase(spec.getMethod())
                                || "PATCH".equalsIgnoreCase(spec.getMethod()))) {
                    bolaOwnership.recordWrite(BolaOwnership.identityOf(spec.getHeaders()));
                }
                report =
                        downgradeUnauthenticatedRead(
                                report, spec, snapBody, sender, authGuard, confirmations, vulnType);

=======
=======
                MatchReport report =
                        evaluateMatch(
                                spec,
                                sequence.getName(),
                                msg,
                                snapBody,
                                snapStatus,
                                snapHeaders,
                                confirmations,
                                verifyClient,
<<<<<<< HEAD
                                verifyTimeoutSeconds,
                                control);

=======
<<<<<<< HEAD
                                verifyTimeoutSeconds,
                                control);

=======
<<<<<<< HEAD
                                verifyTimeoutSeconds,
                                control);

=======
                                verifyTimeoutSeconds);

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                HistoryReference ref =
                        new HistoryReference(session, HistoryReference.TYPE_ZAP_USER, msg);

                if (sequence.getName() != null) {
                    ref.addTag("llmscan:" + sequence.getName());
                }
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
<<<<<<< HEAD
                if (report != null && report.isConfirmed()) {
                    ref.addTag("llmscan:matching=true");
                }
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

                if (extHistory != null) {
                    extHistory.addHistory(ref);
                }
                session.getSiteTree().addPath(ref, msg);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                steps.add(
                        new EchoCheck.Step(
                                spec.getMethod(),
                                spec.getUrl(),
                                spec.getBody(),
                                snapStatus,
                                snapBody));
                stepMessages.add(msg);
                stepRefs.add(ref);

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======

<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                raiseConfirmedAlert(msg, ref, report, vulnType, sequence);

                imported++;
                if (stopOnProbeFailure && (snapStatus < 200 || snapStatus >= 400)) {
                    break;
                }
            } catch (HttpMalformedHeaderException
                    | DatabaseException
                    | IllegalArgumentException e) {
                LOGGER.warn("Skipping request that ZAP could not accept: {}", spec, e);
                output("[llmscan] Skipped (malformed): " + spec);
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (loginStep) {
                    recordOwnLogin(
                            sequence, spec, 0, cache, Map.of(), authGuard, seededCredentials);
                }
<<<<<<< HEAD
=======
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                if (stopOnProbeFailure) {
                    if (observations != null) {
                        observations.add(
                                formatObservation(spec, 0, Map.of(), "")
                                        + "\nprobeFailure=malformed request ("
                                        + e.getClass().getSimpleName()
                                        + ")");
                    }
                    break;
                }
            }
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (knowledge != null) {
            if (confirmations == null) {
                knowledge.recordBaseline(steps);
            } else if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
<<<<<<< HEAD
                knowledge.recordProbedProperties(sentProperties);
=======
<<<<<<< HEAD
                knowledge.recordProbedProperties(sentProperties);
=======
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                confirmByEcho(
                        sequence,
                        steps,
                        stepMessages,
                        stepRefs,
                        confirmations,
                        confirmationsBefore,
                        knowledge,
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                        vulnType,
                        sentProperties,
                        credentialHeaders,
                        sender);
            }
        }
<<<<<<< HEAD
=======
=======
                        vulnType);
            }
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        List<String> pendingAliases = cache.getPendingAliases();
        if (!pendingAliases.isEmpty()) {
            output(
                    "[llmscan] Extract aliases unresolved at end of scenario "
                            + sequence.getName()
                            + ": "
                            + pendingAliases);
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (confirmations != null) {
            // An attack/verification scenario (an LLM-generated scenario or a deterministic
            // over-posting probe) gets its own fresh cache from the caller and nothing reads it
            // afterward: clear it explicitly so no value it extracted can ever leak into a later,
            // unrelated scenario. (Baseline/auth sequences, confirmations == null, are exempt:
            // BaselineProbe/Authenticator read the token/cookies out of this same cache right after
            // this call returns.)
            cache.clearAfterSequence();
        }
        return imported;
    }

    /**
     * Adds to a scenario's own registration the fields the server required in an earlier accepted
     * registration, so a signup that merely forgot one (HTTP 422) does not sink the scenario.
     */
    private static void completeRegistrationBody(
            RequestSequence sequence,
            HttpRequestSpec spec,
            ScanKnowledge knowledge,
            List<MatchReport> confirmations) {
        if (knowledge == null
                || confirmations == null
                || !ScenarioAuthGuard.isRegistrationStep(spec)) {
            return;
        }
        List<String> added = new ArrayList<>();
        String completed =
                AccountShape.complete(
                        spec.getBody(),
                        knowledge.acceptedTemplate("registration", spec.getMethod(), spec.getUrl()),
                        added);
        if (!added.isEmpty()) {
            spec.setBody(completed);
            output(
                    "[llmscan] Scenario "
                            + sequence.getName()
                            + ": registration body completed with fields the accepted signup"
                            + " requires: "
                            + added);
        }
    }

    /**
     * For a privilege claim, repeats reads that were denied to an ordinary user with the scenario's
     * own credentials. Returns why the claim is not proven (still denied), or {@code null}.
     */
    private static String privilegeDenial(
            String claim,
            Set<String> sentProperties,
            Map<String, String> credentialHeaders,
            HttpSender sender,
            ScanKnowledge knowledge) {
        if (sender == null
                || knowledge == null
                || !PrivilegeCorroboration.isPrivilegeClaim(claim, sentProperties)) {
            return null;
        }
        List<String> denied = knowledge.deniedReads(2);
        if (denied.isEmpty()) {
            output(
                    "[llmscan] Privilege claim not corroborated: no read denied to an ordinary user"
                            + " is known yet.");
            return null;
        }
        List<Integer> statuses = new ArrayList<>();
        for (String url : denied) {
            try {
                HttpRequestSpec probe = new HttpRequestSpec();
                probe.setMethod("GET");
                probe.setUrl(url);
                Map<String, String> headers = new LinkedHashMap<>(credentialHeaders);
                headers.put("Accept", "application/json");
                probe.setHeaders(headers);
                HttpMessage message = HttpMessageFactory.toHttpMessage(probe);
                RequestPacer.awaitPermit();
                sender.sendAndReceive(message, false);
                statuses.add(readStatusCode(message));
            } catch (Exception e) {
                LOGGER.debug("Privilege corroboration request failed: {}", e.getMessage());
            }
        }
        PrivilegeCorroboration.Verdict verdict = PrivilegeCorroboration.verdict(statuses);
        output(
                "[llmscan] Privilege corroboration: "
                        + denied
                        + " -> "
                        + statuses
                        + " = "
                        + verdict);
        return verdict == PrivilegeCorroboration.Verdict.STILL_DENIED
                ? "the privilege value is reflected, but "
                        + denied
                        + " (denied to an ordinary user) is still denied with the scenario's own"
                        + " credentials (HTTP "
                        + statuses
                        + ")"
                : null;
    }

    /** The last write step (POST/PUT/PATCH, HTTP 2xx) at or before this point in the scenario. */
    private static EchoCheck.Step lastSuccessfulWrite(List<EchoCheck.Step> steps) {
        for (int i = steps.size() - 1; i >= 0; i--) {
            EchoCheck.Step step = steps.get(i);
            if (isWriteMethod(step.method()) && step.status() >= 200 && step.status() < 300) {
                return step;
            }
        }
        return null;
    }

    private static boolean isWriteMethod(String method) {
        return "POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method);
    }

    /**
     * Repeats a successful write with one more property added - a name and value built to be
     * impossible to collide with any real schema - and reads it back the same way. See {@link
     * DecoyCorroboration} for why this tells apart a write endpoint that genuinely stores a named
     * property from one that echoes whatever JSON object it is sent, for any property category and
     * any application.
     *
     * @param write the write to repeat (the one the finding's property was injected into)
     * @param readHeaders headers of the read that observed the original property (reused so the
     *     decoy read goes out as the same identity)
     * @return why the finding is not proven, or {@code null} when it stands (including when the
     *     check could not be run at all, so a non-JSON or rejected decoy write never counts against
     *     a finding)
     */
    private static String decoyDenial(
            EchoCheck.Step write,
            String readMethod,
            String readUrl,
            Map<String, String> readHeaders,
            Map<String, String> writeHeaders,
            HttpSender sender) {
        if (sender == null || write == null) {
            return null;
        }
        String seed =
                Long.toString(
                        java.util.concurrent.ThreadLocalRandom.current()
                                .nextLong(100_000_000L, 999_999_999L));
        String name = DecoyCorroboration.decoyName(seed);
        String value = DecoyCorroboration.decoyValue(seed);
        String decoyBody = DecoyCorroboration.addDecoyField(write.body(), name, value);
        if (decoyBody == null) {
            return null;
        }
        try {
            HttpRequestSpec decoyWrite = new HttpRequestSpec();
            decoyWrite.setMethod(write.method());
            decoyWrite.setUrl(write.url());
            Map<String, String> headers = new LinkedHashMap<>(writeHeaders);
            headers.put("Content-Type", "application/json");
            headers.put("Accept", "application/json");
            decoyWrite.setHeaders(headers);
            decoyWrite.setBody(decoyBody);
            HttpMessage writeMsg = HttpMessageFactory.toHttpMessage(decoyWrite);
            RequestPacer.awaitPermit();
            sender.sendAndReceive(writeMsg, false);
            int writeStatus = readStatusCode(writeMsg);
            if (writeStatus < 200 || writeStatus >= 300) {
                output(
                        "[llmscan] Decoy corroboration inconclusive: the decoy write itself was"
                                + " rejected (HTTP "
                                + writeStatus
                                + ").");
                return null;
            }

            // The original evidence was the write's OWN response (no separate read step exists):
            // the only faithful way to repeat it is to check the decoy write's own response too,
            // never a fresh GET that may be scoped differently (e.g. "my own records", which the
            // write itself can silently fall outside of - see EchoCheck.find).
            boolean selfReferential =
                    readMethod.equals(write.method()) && readUrl.equals(write.url());
            String readBody;
            if (selfReferential) {
                readBody = readResponseBody(writeMsg);
            } else {
                HttpRequestSpec decoyRead = new HttpRequestSpec();
                decoyRead.setMethod(readMethod);
                decoyRead.setUrl(readUrl);
                decoyRead.setHeaders(new LinkedHashMap<>(readHeaders));
                HttpMessage readMsg = HttpMessageFactory.toHttpMessage(decoyRead);
                RequestPacer.awaitPermit();
                sender.sendAndReceive(readMsg, false);
                readBody = readResponseBody(readMsg);
            }
            boolean echoed = EchoCheck.echoesProperty(readBody, name, value);
            output(
                    "[llmscan] Decoy corroboration: "
                            + write.method()
                            + " "
                            + write.url()
                            + " + "
                            + name
                            + "="
                            + value
                            + " -> "
                            + (echoed
                                    ? "echoed back (endpoint reflects arbitrary input)"
                                    : "not echoed back"));
            return echoed
                    ? "the same write endpoint also echoes a never-declared decoy property ('"
                            + name
                            + "') unchanged, so it appears to reflect arbitrary input rather than"
                            + " store named fields; the originally injected property's being"
                            + " returned is not evidence on its own"
                    : null;
        } catch (Exception e) {
            LOGGER.debug("Decoy corroboration failed: {}", e.getMessage());
            return null;
        }
    }

    /**
     * Combines the privilege-specific corroboration (when the claim is about a privilege) with the
     * decoy corroboration (always, for every category): either can withhold confirmation.
     */
    private static String injectionDenial(
            String claim,
            Set<String> sentProperties,
            Map<String, String> credentialHeaders,
            HttpSender sender,
            ScanKnowledge knowledge,
            EchoCheck.Step write,
            String readMethod,
            String readUrl,
            Map<String, String> readHeaders) {
        String privilege =
                privilegeDenial(claim, sentProperties, credentialHeaders, sender, knowledge);
        if (privilege != null) {
            return privilege;
        }
        return decoyDenial(write, readMethod, readUrl, readHeaders, credentialHeaders, sender);
    }

    /** Turns a confirmed finding into a not-confirmed one when it is not proven. */
    private static MatchReport downgradeUnprovenPrivilege(
            MatchReport report,
            List<EchoCheck.Step> steps,
            HttpRequestSpec readSpec,
            Set<String> sentProperties,
            Map<String, String> credentialHeaders,
            HttpSender sender,
            ScanKnowledge knowledge,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType) {
        if (report == null
                || !report.isConfirmed()
                || vulnType != VulnerabilityType.MASS_ASSIGNMENT) {
            return report;
        }
        String denial =
                injectionDenial(
                        report.getMatching(),
                        sentProperties,
                        credentialHeaders,
                        sender,
                        knowledge,
                        lastSuccessfulWrite(steps),
                        readSpec.getMethod(),
                        readSpec.getUrl(),
                        readSpec.getHeaders());
        if (denial == null) {
            return report;
        }
        MatchReport downgraded =
                MatchReport.forLlmVerify(
                        report.getSequenceName(),
                        report.getRequestLabel(),
                        report.getMatching(),
                        "downgraded: " + denial,
                        false);
        if (confirmations != null) {
            confirmations.remove(report);
            confirmations.add(downgraded);
        }
        output("[llmscan] MATCH DOWNGRADED (not proven): " + denial);
        logMatchResult(downgraded);
        return downgraded;
    }

<<<<<<< HEAD
    /** BOLA only: withholds confirmation unless the reader differs from the object's creator. */
    private static MatchReport downgradeSameIdentity(
            MatchReport report,
            HttpRequestSpec confirmSpec,
            int status,
            String body,
            boolean loginOrRegistration,
            BolaOwnership ownership,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType) {
        if (report == null || !report.isConfirmed() || vulnType != VulnerabilityType.BOLA) {
            return report;
        }
        String denial =
                BolaOwnership.responseDenial(
                        confirmSpec.getMethod(), status, body, loginOrRegistration);
        if (denial == null) {
            denial = ownership.denial(BolaOwnership.identityOf(confirmSpec.getHeaders()));
        }
        if (denial == null) {
            return report;
        }
        MatchReport downgraded =
                MatchReport.forLlmVerify(
                        report.getSequenceName(),
                        report.getRequestLabel(),
                        report.getMatching(),
                        "downgraded: " + denial,
                        false);
        if (confirmations != null) {
            confirmations.remove(report);
            confirmations.add(downgraded);
        }
        output("[llmscan] MATCH DOWNGRADED (not proven): " + denial);
        logMatchResult(downgraded);
        return downgraded;
    }

    /**
     * BOLA only: a read that the scenario's own user may make is not an object-level authorization
     * failure when the same request without any credential returns the same body, because then the
     * object is simply served to everyone (missing authentication, not a check that fails to
     * compare the caller with the owner). Only runs when the scenario logged in as its own user
     * (the application has an authentication mechanism) and only for safe methods.
     */
    private static MatchReport downgradeUnauthenticatedRead(
            MatchReport report,
            HttpRequestSpec readSpec,
            String readBody,
            HttpSender sender,
            ScenarioAuthGuard authGuard,
            List<MatchReport> confirmations,
            VulnerabilityType vulnType) {
        if (report == null
                || !report.isConfirmed()
                || vulnType != VulnerabilityType.BOLA
                || sender == null
                || !authGuard.hasOwnIdentity()
                || !"GET".equalsIgnoreCase(readSpec.getMethod())) {
            return report;
        }
        try {
            HttpRequestSpec control = new HttpRequestSpec();
            control.setMethod(readSpec.getMethod());
            control.setUrl(readSpec.getUrl());
            Map<String, String> headers = new LinkedHashMap<>();
            readSpec.getHeaders()
                    .forEach(
                            (name, value) -> {
                                if (!ScenarioAuthGuard.isCredentialHeader(name)) {
                                    headers.put(name, value);
                                }
                            });
            control.setHeaders(headers);
            HttpMessage controlMsg = HttpMessageFactory.toHttpMessage(control);
            RequestPacer.awaitPermit();
            sender.sendAndReceive(controlMsg, false);
            int status = readStatusCode(controlMsg);
            String body = readResponseBody(controlMsg);
            boolean sameBody =
                    status >= 200
                            && status < 300
                            && body != null
                            && readBody != null
                            && body.strip().equals(readBody.strip());
            output(
                    "[llmscan] Unauthenticated control: "
                            + readSpec.getMethod()
                            + " "
                            + readSpec.getUrl()
                            + " without credentials -> HTTP "
                            + status
                            + (sameBody ? " (same body)" : ""));
            if (!sameBody) {
                return report;
            }
            MatchReport downgraded =
                    MatchReport.forLlmVerify(
                            report.getSequenceName(),
                            report.getRequestLabel(),
                            report.getMatching(),
                            "downgraded: the same request without any credential returns the"
                                    + " same body, so the object is served to everyone (missing"
                                    + " authentication, not a failed object-level check)",
                            false);
            if (confirmations != null) {
                confirmations.remove(report);
                confirmations.add(downgraded);
            }
            output("[llmscan] MATCH DOWNGRADED (not proven): object served without credentials");
            logMatchResult(downgraded);
            return downgraded;
        } catch (Exception e) {
            LOGGER.debug("Unauthenticated control failed: {}", e.getMessage());
            return report;
        }
    }

=======
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Records the outcome of one of the scenario's own login steps and logs a failure. */
    private static void recordOwnLogin(
            RequestSequence sequence,
            HttpRequestSpec spec,
            int status,
            RequestCache cache,
            Map<String, String> cookiesBefore,
            ScenarioAuthGuard authGuard,
            Set<String> seededCredentials) {
        List<String> missing =
                spec.getExtract().keySet().stream().filter(a -> !cache.containsKey(a)).toList();
        Map<String, String> newCookies = new LinkedHashMap<>();
        cache.getCapturedCookies()
                .forEach(
                        (name, value) -> {
                            if (!value.equals(cookiesBefore.get(name))) {
                                newCookies.put(name, value);
                            }
                        });
        String failure = authGuard.recordLogin(status, missing, newCookies);
        if (failure != null) {
            // The scenario no longer has a valid identity: an explicit {{auth_token}} (the seeded
            // session) must not stand in for the failed login either.
            seededCredentials.forEach(cache::remove);
            output(
                    "[llmscan] Scenario "
                            + sequence.getName()
                            + ": "
                            + failure
                            + " at "
                            + spec.getMethod()
                            + " "
                            + spec.getUrl()
                            + ". Later requests will NOT fall back to the pre-authenticated"
                            + " session, and this scenario will not be counted as confirmed.");
        }
    }

    /** A not-confirmed report for a check skipped because the scenario's own login failed. */
    private static MatchReport blockedReport(
            RequestSequence sequence,
            HttpRequestSpec spec,
            String reason,
            List<MatchReport> confirmations) {
        MatchReport report =
                MatchReport.forLlmVerify(
                        sequence.getName(),
                        spec.getMethod() + " " + spec.getUrl(),
                        spec.getMatching(),
                        "skipped: " + reason,
                        false);
        logMatchResult(report);
        if (confirmations != null) {
            confirmations.add(report);
        }
        return report;
    }

<<<<<<< HEAD
=======
=======
        return imported;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Adds the configured session headers (e.g. a bearer token) to a request unless the request
     * already sets a header with the same name (case-insensitive), so authentication is applied
     * uniformly without the LLM having to remember it.
     */
    private static void injectSessionHeaders(
            HttpRequestSpec spec, Map<String, String> sessionHeaders) {
        if (sessionHeaders == null || sessionHeaders.isEmpty()) {
            return;
        }
        Map<String, String> headers = spec.getHeaders();
        for (Map.Entry<String, String> entry : sessionHeaders.entrySet()) {
            boolean present =
                    headers.keySet().stream().anyMatch(h -> h.equalsIgnoreCase(entry.getKey()));
            if (!present) {
                headers.put(entry.getKey(), entry.getValue());
            }
        }
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /** Adds a deterministic confirmation when the LLM's own check missed an accepted property. */
    private static void confirmByEcho(
            RequestSequence sequence,
            List<EchoCheck.Step> steps,
            List<HttpMessage> messages,
            List<HistoryReference> refs,
            List<MatchReport> confirmations,
            int confirmationsBefore,
            ScanKnowledge knowledge,
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            VulnerabilityType vulnType,
            Set<String> sentProperties,
            Map<String, String> credentialHeaders,
            HttpSender sender) {
<<<<<<< HEAD
=======
=======
            VulnerabilityType vulnType) {
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        boolean alreadyConfirmed =
                confirmations.subList(confirmationsBefore, confirmations.size()).stream()
                        .anyMatch(MatchReport::isConfirmed);
        if (alreadyConfirmed) {
            return;
        }
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        var echoFound = EchoCheck.find(steps, knowledge.getKnownGoodWrites());
        if (echoFound.isPresent()) {
            var finding = echoFound.get();
            String denial =
                    injectionDenial(
                            finding.property(),
                            sentProperties,
                            credentialHeaders,
                            sender,
                            knowledge,
                            finding.write(),
                            finding.read().method(),
                            finding.read().url(),
                            credentialHeaders);
            if (denial != null) {
                output("[llmscan] Echo of '" + finding.property() + "' not counted: " + denial);
                return;
            }
            boolean ownResponse = finding.readIndex() == finding.writeIndex();
            String matching =
                    "Deterministic echo check: property '"
                            + finding.property()
                            + "' (not sent by any ordinary request) was injected with"
                            + " value '"
                            + finding.value()
                            + "' in "
                            + finding.write().method()
                            + " "
                            + finding.write().url()
                            + " (HTTP "
                            + finding.write().status()
                            + ")"
                            + (ownResponse
                                    ? " and returned unchanged in that same write's own response."
                                    : " and read back unchanged by GET "
                                            + finding.read().url()
                                            + " (HTTP 200).");
            MatchReport report =
                    MatchReport.forLlmVerify(
                            sequence.getName(),
                            "GET " + finding.read().url(),
                            matching,
                            "deterministic echo: " + finding.property() + "=" + finding.value(),
                            true);
            confirmations.add(report);
            output("[llmscan] MATCH CONFIRMED (deterministic echo): " + matching);
            logMatchResult(report);
            refs.get(finding.readIndex()).addTag("llmscan:matching=true");
            raiseConfirmedAlert(
                    messages.get(finding.readIndex()),
                    refs.get(finding.readIndex()),
                    report,
                    vulnType,
                    sequence);
            return;
        }

        EchoCheck.findOverwrite(steps)
                .ifPresent(
                        finding -> {
                            String denial =
                                    injectionDenial(
                                            finding.property(),
                                            sentProperties,
                                            credentialHeaders,
                                            sender,
                                            knowledge,
                                            finding.secondWrite(),
                                            finding.read().method(),
                                            finding.read().url(),
                                            credentialHeaders);
                            if (denial != null) {
                                output(
                                        "[llmscan] Id-collision overwrite of '"
                                                + finding.property()
                                                + "' not counted: "
                                                + denial);
                                return;
                            }
                            String matching =
                                    "Deterministic id-collision check: a second, independent "
                                            + finding.secondWrite().method()
                                            + " "
                                            + finding.secondWrite().url()
                                            + " (HTTP "
                                            + finding.secondWrite().status()
                                            + ") reused the id an earlier successful write"
                                            + " ("
                                            + finding.firstWrite().method()
                                            + " "
                                            + finding.firstWrite().url()
                                            + ", HTTP "
                                            + finding.firstWrite().status()
                                            + ") had just created, and GET "
                                            + finding.read().url()
                                            + " (HTTP 200) now shows the second write's own value"
                                            + " for '"
                                            + finding.property()
                                            + "' ('"
                                            + finding.value()
                                            + "'): nothing checked that the id was unique or owned"
                                            + " by whoever sent the first write.";
<<<<<<< HEAD
=======
=======
        EchoCheck.find(steps, knowledge.getKnownGoodWrites())
                .ifPresent(
                        finding -> {
                            String matching =
                                    "Deterministic echo check: property '"
                                            + finding.property()
                                            + "' (not sent by any ordinary request) was injected with"
                                            + " value '"
                                            + finding.value()
                                            + "' in "
                                            + finding.write().method()
                                            + " "
                                            + finding.write().url()
                                            + " (HTTP "
                                            + finding.write().status()
                                            + ") and read back unchanged by GET "
                                            + finding.read().url()
                                            + " (HTTP 200).";
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            MatchReport report =
                                    MatchReport.forLlmVerify(
                                            sequence.getName(),
                                            "GET " + finding.read().url(),
                                            matching,
<<<<<<< HEAD
                                            "deterministic id-collision overwrite: "
=======
<<<<<<< HEAD
                                            "deterministic id-collision overwrite: "
=======
                                            "deterministic echo: "
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                                                    + finding.property()
                                                    + "="
                                                    + finding.value(),
                                            true);
                            confirmations.add(report);
<<<<<<< HEAD
                            output(
                                    "[llmscan] MATCH CONFIRMED (id-collision overwrite): "
                                            + matching);
=======
<<<<<<< HEAD
                            output(
                                    "[llmscan] MATCH CONFIRMED (id-collision overwrite): "
                                            + matching);
=======
                            output("[llmscan] MATCH CONFIRMED (deterministic echo): " + matching);
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                            logMatchResult(report);
                            refs.get(finding.readIndex()).addTag("llmscan:matching=true");
                            raiseConfirmedAlert(
                                    messages.get(finding.readIndex()),
                                    refs.get(finding.readIndex()),
                                    report,
                                    vulnType,
                                    sequence);
                        });
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static String formatObservation(
            HttpRequestSpec spec, int status, Map<String, String> headers, String responseBody) {
        String requestBody = redactJson(spec.getBody());
        String response = redactJson(responseBody);
        if (requestBody.length() > 1200) requestBody = requestBody.substring(0, 1200) + "…";
        if (response.length() > 3000) response = response.substring(0, 3000) + "…";
        String contentType = headers.getOrDefault("content-type", "");
        Map<String, String> safeRequestHeaders = new LinkedHashMap<>();
        spec.getHeaders()
                .forEach(
                        (name, value) -> {
                            if (!name.matches(
                                    "(?i).*auth.*|.*cookie.*|.*token.*|.*secret.*|.*key.*")) {
                                safeRequestHeaders.put(name, value);
                            }
                        });
        return "request="
                + spec.getMethod()
                + " "
                + redactUrl(spec.getUrl())
                + "\nrequestHeaders="
                + safeRequestHeaders
                + "\nrequestBody="
                + requestBody
                + "\nresponseStatus="
                + status
                + "\nresponseContentType="
                + contentType
                + "\nresponseBody="
                + response;
    }

    private static String redactUrl(String url) {
        if (url == null) return "";
        return url.replaceAll(
                "(?i)([?&](?:password|token|secret|api[_-]?key)=)[^&#]*", "$1[REDACTED]");
    }

    private static String redactJson(String value) {
        if (value == null || value.isBlank()) return "(empty)";
        try {
            com.fasterxml.jackson.databind.JsonNode root =
                    new com.fasterxml.jackson.databind.ObjectMapper().readTree(value);
            redactSensitiveFields(root);
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(root);
        } catch (Exception ignored) {
            return value.replaceAll(
                    "(?i)(\\\"(?:password|token|secret|authorization|cookie|api[_-]?key)\\\"\\s*:\\s*\\\")([^\\\"]*)(\\\")",
                    "$1[REDACTED]$3");
        }
    }

    private static void redactSensitiveFields(com.fasterxml.jackson.databind.JsonNode node) {
        if (node == null) return;
        if (node.isObject()) {
            com.fasterxml.jackson.databind.node.ObjectNode object =
                    (com.fasterxml.jackson.databind.node.ObjectNode) node;
            java.util.Iterator<String> names = object.fieldNames();
            java.util.List<String> fields = new java.util.ArrayList<>();
            names.forEachRemaining(fields::add);
            for (String name : fields) {
                if (name.matches(
                        "(?i).*password.*|.*token.*|.*secret.*|.*auth.*|.*cookie.*|.*key.*")) {
                    object.put(name, "[REDACTED]");
                } else {
                    redactSensitiveFields(object.get(name));
                }
            }
        } else if (node.isArray()) {
            node.forEach(HistoryImporter::redactSensitiveFields);
        }
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
                raiseConfirmedAlert(msg, ref, report, vulnType);

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                imported++;
            } catch (HttpMalformedHeaderException | DatabaseException e) {
                LOGGER.warn("Skipping request that ZAP could not accept: {}", spec, e);
                output("[llmscan] Skipped (malformed): " + spec);
            }
        }
        return imported;
    }

<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    /**
     * Đánh giá xác nhận: ưu tiên flow LLM 2 bước (chuỗi matching), fallback legacy manual khi không
     * có matching.
     *
     * @return the evaluation report, or {@code null} if the request declared no criterion
     */
    private static MatchReport evaluateMatch(
            HttpRequestSpec spec,
            String sequenceName,
            HttpMessage msg,
            String responseBody,
            int actualStatus,
            Map<String, String> actualHeaders,
            List<MatchReport> confirmations,
            LlmClient verifyClient,
<<<<<<< HEAD
            int verifyTimeoutSeconds,
            ScanControl control,
            VulnerabilityType vulnType) {
=======
<<<<<<< HEAD
            int verifyTimeoutSeconds,
            ScanControl control) {
=======
<<<<<<< HEAD
            int verifyTimeoutSeconds,
            ScanControl control) {
=======
<<<<<<< HEAD
            int verifyTimeoutSeconds,
            ScanControl control) {
=======
<<<<<<< HEAD
            int verifyTimeoutSeconds,
            ScanControl control) {
=======
            int verifyTimeoutSeconds) {
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (!spec.hasMatchCriteria()) {
            return null;
        }
        String requestLabel = spec.getMethod() + " " + spec.getUrl();
        if (actualHeaders == null) {
            actualHeaders = new LinkedHashMap<>();
        }

        // ---- Version mới: LLM verify lần 2 từ chuỗi matching ----
        if (spec.hasMatching()) {
            String matching = spec.getMatching();
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            List<String> unresolvedMatching = spec.getUnresolvedMatchingPlaceholders();
            if (!unresolvedMatching.isEmpty()) {
                output(
                        "[llmscan] MATCHING has unresolved placeholders: "
                                + unresolvedMatching
                                + " | verifier skipped");
                MatchReport report =
                        MatchReport.forLlmVerify(sequenceName, requestLabel, matching, "", false);
                logMatchResult(report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            if (verifyClient == null) {
                LOGGER.warn(
                        "No LLM verifier available, matching cannot be confirmed: {}", matching);
                MatchReport report =
                        MatchReport.forLlmVerify(sequenceName, requestLabel, matching, "", false);
                logMatchResult(report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            }
<<<<<<< HEAD
            if (control != null && !control.awaitIfRunning()) {
                return null;
            }
=======
<<<<<<< HEAD
            if (control != null && !control.awaitIfRunning()) {
                return null;
            }
=======
<<<<<<< HEAD
            if (control != null && !control.awaitIfRunning()) {
                return null;
            }
=======
<<<<<<< HEAD
            if (control != null && !control.awaitIfRunning()) {
                return null;
            }
=======
<<<<<<< HEAD
            if (control != null && !control.awaitIfRunning()) {
                return null;
            }
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            try {
                LlmVerifier.VerifyResult vr =
                        LlmVerifier.verify(
                                verifyClient,
<<<<<<< HEAD
                                PromptTemplates.getVerifySystemPrompt(vulnType),
=======
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                                matching,
                                requestLabel,
                                actualStatus,
                                actualHeaders,
                                responseBody,
                                verifyTimeoutSeconds);
                // Output đúng luồng: 1 dòng request + 1 dòng response nguyên bản của lần call 2.
                String apiTag = apiTag(verifyClient);
                output("[llmscan] request:" + apiTag + vr.getUserPrompt());
                String raw = vr.getRawResponse();
                output(
                        "[llmscan] response:"
                                + apiTag
                                + (raw == null ? "null" : raw)
                                + " (len="
                                + (raw == null ? -1 : raw.length())
                                + ")");
                MatchReport report =
                        MatchReport.forLlmVerify(
                                sequenceName,
                                requestLabel,
                                matching,
                                vr.getRawResponse(),
                                vr.isConfirmed());
                LOGGER.warn(
                        "[llmscan] {}: {}",
                        vr.isConfirmed() ? "MATCH CONFIRMED" : "MATCH NOT CONFIRMED",
                        report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            } catch (Exception e) {
                LOGGER.warn("LLM verify call failed: {}", e.getMessage(), e);
                // In nguyên bản lỗi provider (đã kèm rawBody/finish_reason) ra response.
                output("[llmscan] response:" + apiTag(verifyClient) + "FAILED: " + e.getMessage());
                MatchReport report =
                        MatchReport.forLlmVerify(sequenceName, requestLabel, matching, "", false);
                logMatchResult(report);
                if (confirmations != null) {
                    confirmations.add(report);
                }
                return report;
            }
        }

        // ---- Legacy fallback: matching thủ công ----
        MatchReport report =
                ResponseMatcher.evaluate(
                        responseBody,
                        actualStatus,
                        actualHeaders,
                        spec.getMatch(),
                        spec.getMatchStatus(),
                        spec.getMatchHeaders(),
                        sequenceName,
                        requestLabel);
        logMatchResult(report);
        if (confirmations != null) {
            confirmations.add(report);
        }
        return report;
    }

    /**
     * Raises the add-on's alert that corresponds to the vulnerability being tested when the request
     * was confirmed by the existing match evaluation. A confirmed match always raises an alert, so
     * the add-on's "warning flag" is turned on as soon as the LLM-declared match criteria are
     * satisfied by a real response.
     */
    private static void raiseConfirmedAlert(
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            HttpMessage msg,
            HistoryReference ref,
            MatchReport report,
            VulnerabilityType vulnType,
            RequestSequence sequence) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            HttpMessage msg, HistoryReference ref, MatchReport report, VulnerabilityType vulnType) {
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        if (report == null || !report.isConfirmed()) {
            return;
        }
        String evidence = buildEvidence(report);
        String otherInfo = buildOtherInfo(report);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        String scenario = buildScenarioDetails(sequence, report);
        if (vulnType == VulnerabilityType.BOLA) {
            BolaAlert.raise(msg, ref, evidence, otherInfo, scenario);
        } else if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
            MassAssignmentAlert.raise(msg, ref, evidence, otherInfo, scenario);
        }
    }

    /** Formats the executed flow for alert descriptions, redacting credential-like fields. */
    private static String buildScenarioDetails(RequestSequence sequence, MatchReport report) {
        StringBuilder details = new StringBuilder();
        details.append("Scenario: ").append(sequence.getName()).append(System.lineSeparator());
        details.append("Confirmed matching: ")
                .append(report.getMatching())
                .append(System.lineSeparator());
        int step = 0;
        for (HttpRequestSpec request : sequence.getRequests()) {
            details.append(System.lineSeparator())
                    .append("Step ")
                    .append(++step)
                    .append(": ")
                    .append(request.getMethod())
                    .append(' ')
                    .append(redactSensitiveUrl(request.getUrl()))
                    .append(System.lineSeparator());
            for (Map.Entry<String, String> header : request.getHeaders().entrySet()) {
                String key = header.getKey();
                String lower = key.toLowerCase();
                String value =
                        lower.contains("authorization")
                                        || lower.contains("cookie")
                                        || lower.contains("token")
                                        || lower.contains("secret")
                                        || lower.contains("api-key")
                                        || lower.contains("apikey")
                                        || lower.equals("key")
                                ? "[REDACTED]"
                                : header.getValue();
                details.append("  ")
                        .append(key)
                        .append(": ")
                        .append(value)
                        .append(System.lineSeparator());
            }
            String body = redactSensitiveBody(request.getBody());
            if (body != null && !body.isBlank()) {
                details.append("  Body: ").append(body).append(System.lineSeparator());
            }
            if (details.length() > 16000) {
                details.append("[Scenario details truncated]").append(System.lineSeparator());
                break;
            }
        }
        return details.toString();
    }

    private static String redactSensitiveBody(String body) {
        if (body == null) return null;
        return body.replaceAll(
                "(?i)(\\\"(?:password|token|authorization|api[_-]?key|secret|accessToken|refreshToken)\\\"\\s*:\\s*)(?:\\\"(?:\\\\.|[^\\\"\\\\])*\\\"|[^,}\\s]+)",
                "$1\\\"[REDACTED]\\\"");
    }

    private static String redactSensitiveUrl(String url) {
        if (url == null) return "";
        return url.replaceAll(
                "(?i)([?&](?:password|token|access_token|refresh_token|api[_-]?key|secret)=)[^&#]*",
                "$1[REDACTED]");
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        if (vulnType == VulnerabilityType.BOLA) {
            BolaAlert.raise(msg, ref, evidence, otherInfo);
        } else if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
            MassAssignmentAlert.raise(msg, ref, evidence, otherInfo);
        }
    }

>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static String buildEvidence(MatchReport report) {
        if (report.isLlmVerified()) {
            String raw = report.getVerifierRaw();
            if (raw != null && !raw.isBlank()) {
                return raw.length() > 500 ? raw.substring(0, 500) : raw;
            }
            return report.getMatching() == null ? "" : report.getMatching();
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : report.getActual().entrySet()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(entry.getKey()).append('=').append(entry.getValue());
        }
        if (sb.length() == 0 && report.getActualStatus() != null) {
            sb.append("status=").append(report.getActualStatus());
        }
        return sb.toString();
    }

    private static String buildOtherInfo(MatchReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("Sequence: ").append(report.getSequenceName()).append(System.lineSeparator());
        sb.append("Request: ").append(report.getRequestLabel()).append(System.lineSeparator());
        if (report.isLlmVerified()) {
            sb.append("Matching: ").append(report.getMatching()).append(System.lineSeparator());
            sb.append("LLM verify raw (lần 2): ")
                    .append(report.getVerifierRaw())
                    .append(System.lineSeparator());
            sb.append("Verdict: ")
                    .append(report.isConfirmed() ? "true" : "fail")
                    .append(System.lineSeparator());
            return sb.toString();
        }
        if (!report.getActual().isEmpty()) {
            sb.append("Matched body fields: ")
                    .append(report.getActual())
                    .append(System.lineSeparator());
        }
        if (report.getActualStatus() != null) {
            sb.append("Matched status: ")
                    .append(report.getActualStatus())
                    .append(System.lineSeparator());
        }
        if (!report.getActualHeaders().isEmpty()) {
            sb.append("Matched headers: ")
                    .append(report.getActualHeaders())
                    .append(System.lineSeparator());
        }
        return sb.toString();
    }

    /**
     * Logs the whole match result with the declared criteria and the matching evidence, both to the
     * log file and the Output panel (via {@link #output(String)}). Confirmed matches are logged as
     * warnings, not confirmed as info.
     */
    private static void logMatchResult(MatchReport report) {
        String line =
                "[llmscan] "
                        + (report.isConfirmed() ? "MATCH CONFIRMED" : "MATCH NOT CONFIRMED")
                        + ": "
                        + report;
        if (report.isConfirmed()) {
            LOGGER.warn(line);
        } else {
            LOGGER.info(line);
        }
        output(line);
    }

    /**
     * Collects the response headers into a map keyed by lower-cased header name (first value wins),
     * so header matching is case-insensitive.
     */
    private static Map<String, String> extractResponseHeaders(HttpMessage msg) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (msg.getResponseHeader() != null) {
            for (HttpHeaderField field : msg.getResponseHeader().getHeaders()) {
                headers.putIfAbsent(field.getName().toLowerCase(), field.getValue());
            }
        }
        return headers;
    }

    private static String formatHeaders(Map<String, String> headers) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(e.getKey()).append(": ").append(e.getValue());
        }
        return sb.toString();
    }

    /**
     * Nhãn API vừa dùng cho lần call 2, ví dụ "[API 2/2] ", rỗng nếu không phải rotating client.
     */
    private static String apiTag(LlmClient verifyClient) {
        try {
            if (verifyClient instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                int size = rotating.size();
                int last = rotating.getLastUsedIndex();
                if (last >= 0) {
                    return "[API " + (last + 1) + "/" + size + "] ";
                }
            }
        } catch (Exception e) {
            LOGGER.debug("apiTag failed: {}", e.getMessage());
        }
        return "";
    }

    /**
     * Đọc body từ {@code HttpMessage} theo nhiều fallback. Nguyên nhân empty thường gặp: {@code
     * getResponseBody().toString()} rỗng nhưng bytes vẫn có (charset khác), hoặc body chỉ có sau
     * khi sender điền đầy đủ. Hàm này thử toString trước, rồi tới bytes UTF-8.
     */
    private static String readResponseBody(HttpMessage msg) {
        try {
            if (msg == null || msg.getResponseBody() == null) {
                return "";
            }
            String s = msg.getResponseBody().toString();
            if (s != null && !s.isEmpty()) {
                return s;
            }
            try {
                byte[] bytes = msg.getResponseBody().getBytes();
                if (bytes != null && bytes.length > 0) {
                    return new String(bytes, StandardCharsets.UTF_8);
                }
            } catch (Exception e) {
                LOGGER.debug("Fallback getBytes failed: {}", e.getMessage());
            }
            return s == null ? "" : s;
        } catch (Exception e) {
            LOGGER.debug("readResponseBody failed: {}", e.getMessage());
            return "";
        }
    }

    private static int readStatusCode(HttpMessage msg) {
        try {
            if (msg != null && msg.getResponseHeader() != null) {
                return msg.getResponseHeader().getStatusCode();
            }
        } catch (Exception e) {
            LOGGER.debug("readStatusCode failed: {}", e.getMessage());
        }
        return 0;
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
<<<<<<< HEAD
            } else {
                // Daemon / headless ZAP has no Output panel: keep the progress in zap.log.
                LOGGER.info(message);
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            }
        } catch (Exception e) {
            LOGGER.debug("Could not write to Output panel: {}", e.getMessage());
        }
    }
}
