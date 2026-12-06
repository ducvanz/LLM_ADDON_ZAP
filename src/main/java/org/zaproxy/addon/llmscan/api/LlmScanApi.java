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
package org.zaproxy.addon.llmscan.api;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.ExtensionLlmScan;
import org.zaproxy.addon.llmscan.PromptTemplates;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanMonitorFrame;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.AuthConfig;
import org.zaproxy.addon.llmscan.convert.Authenticator;
import org.zaproxy.addon.llmscan.convert.BaselineProbe;
import org.zaproxy.addon.llmscan.convert.BolaRoundFacts;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.OverpostProbeRunner;
import org.zaproxy.addon.llmscan.convert.RequestCache;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmClientFactory;
import org.zaproxy.addon.llmscan.llm.LlmRequest;
import org.zaproxy.addon.llmscan.llm.ScanOutputBudget;
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
import org.zaproxy.addon.llmscan.parser.LlmResponseParser;
import org.zaproxy.addon.llmscan.parser.OpenApiExtractor;
import org.zaproxy.addon.llmscan.parser.model.ImportResult;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseSet;

/**
 * Exposes the same import functionality as the UI dialog through ZAP's API, so it can be driven
 * from the Automation Framework or scripts (e.g. `zap-cli`, Python zap client) instead of only by
 * hand.
 */
public class LlmScanApi extends ApiImplementor {

    private static final Logger LOGGER = LogManager.getLogger(LlmScanApi.class);
    private static final String PREFIX = "llmscan";
    private static final String ACTION_IMPORT_FILE = "importFile";
    private static final String PARAM_FILE = "file";
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
    private static final String PARAM_AUTH_HEADERS = "authHeaders";
    private static final String PARAM_LOGIN_CURL = "loginCurl";
    private static final String PARAM_LOGIN_SAMPLE = "loginSample";

    private final ExtensionLlmScan extension;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public LlmScanApi(ExtensionLlmScan extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_IMPORT_FILE,
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {
                            PARAM_VULNERABILITY,
                            PARAM_AUTH_HEADERS,
                            PARAM_LOGIN_CURL,
                            PARAM_LOGIN_SAMPLE
                        }));
    }

    // Chức năng: Trả về giá trị Prefix.
    @Override
    public String getPrefix() {
        return PREFIX;
    }

    // Chức năng: Ghi thông tin ra kênh log hoặc giao diện.
    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
            } else {
                LOGGER.info(message);
            }
        } catch (Exception e) {
            LOGGER.debug("Could not write to Output panel: {}", e.getMessage());
        }
    }

    // Chức năng: Đọc số lượt gọi LLM đã thực hiện.
    private static int llmCallCount(LlmClient client) {
        try {
            if (client instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                return rotating.getTotalCalls();
            }
        } catch (Exception e) {
            LOGGER.debug("llmCallCount failed: {}", e.getMessage());
        }
        return -1;
    }

    // Chức năng: Tiếp nhận và xử lý thao tác được yêu cầu.
    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        if (!ACTION_IMPORT_FILE.equals(name)) {
            return super.handleApiAction(name, params);
        }
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
        try {
            File file = new File(params.getString(PARAM_FILE));
            String targetUrl = params.getString(PARAM_TARGET_URL);
            String vulnName = params.optString(PARAM_VULNERABILITY, VulnerabilityType.BOLA.name());
            AuthConfig auth =
                    AuthConfig.from(
                            params.optString(PARAM_AUTH_HEADERS, ""),
                            params.optString(PARAM_LOGIN_CURL, ""),
                            params.optString(PARAM_LOGIN_SAMPLE, ""));
            VulnerabilityType vulnType;
            try {
                vulnType = VulnerabilityType.valueOf(vulnName);
            } catch (IllegalArgumentException e) {
                vulnType = VulnerabilityType.BOLA;
            }

            LOGGER.info(
                    "API importFile action received for: {} | target: {} | vulnerability: {}",
                    file.getAbsolutePath(),
                    targetUrl,
                    vulnType);
            output(
                    "[llmscan] API importFile: "
                            + file.getAbsolutePath()
                            + " | target: "
                            + targetUrl
                            + " | vulnerability: "
                            + vulnType);
            String specContent = Files.readString(file.toPath());
            LOGGER.info("OpenAPI spec size: {} chars", specContent.length());
            output("[llmscan] OpenAPI spec size: " + specContent.length() + " chars");

            OpenApiExtractor extractor = new OpenApiExtractor();
            String extractedApis = extractor.extract(specContent);
            java.util.Map<String, String> tagChunks = ApiTagChunker.batch(extractedApis);
            String authApiMemo =
                    ApiTagChunker.describeAuthApis(
                            extractedApis, vulnType == VulnerabilityType.BOLA);

            java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                    extension.getParam().getUsableApiConfigs();
            output("[llmscan] Số API LLM cấu hình: " + apis.size() + " (xoay vòng round-robin)");
            LlmClient client = LlmClientFactory.createRotating(apis);
            ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
            monitorHolder[0] = monitor;

            output("[llmscan] Starting two-phase reconnaissance and attack scan...");
            ImportResult result = new ImportResult();
            List<String> observations = new ArrayList<>();
            int probeRequestsSent = 0;
            int[] repairBudget = {ScanOutputBudget.BASELINE_REPAIR_CALLS};

            BaselineProbe probe =
                    BaselineProbe.run(
                            extractedApis,
                            targetUrl,
                            extension.getParam().getTimeoutSeconds(),
                            entries -> monitor.updateCache("recon", entries));
            String authMemoNote =
                    Authenticator.apply(
                            auth,
                            probe,
                            extension.getParam().getTimeoutSeconds(),
                            entries -> monitor.updateCache("auth", entries),
                            LlmScanApi::output,
                            null);
            if (probe.isUsable()) {
                output(
                        "[llmscan] Round 1/4: deterministic reconnaissance sent "
                                + probe.getObservations().size()
                                + " request(s), authenticated="
                                + probe.isAuthenticated()
                                + " (LLM baseline skipped).");
                observations.addAll(probe.getObservations());
                probeRequestsSent += probe.getObservations().size();
            }
            if (!probe.isUsable())
                try {
                    output("[llmscan] Round 1/4: generating non-attack baseline requests...");
                    for (java.util.Map.Entry<String, String> baselineChunk : tagChunks.entrySet()) {
                        String batchApis =
                                ApiTagChunker.filterProtectedOperations(
                                        baselineChunk.getValue(), probe.isAuthenticated());
                        if ("[]".equals(batchApis)) {
                            output(
                                    "[llmscan] Baseline skipped protected batch without an authenticated session: "
                                            + baselineChunk.getKey());
                            continue;
                        }
                        String reconMemo =
                                ApiTagChunker.memoForBatch(
                                        probe.describeSeededCache()
                                                + probe.describeKnowledge()
                                                + String.join("\n", observations),
                                        batchApis);
                        output("[llmscan] Baseline reconnaissance tag=" + baselineChunk.getKey());
                        String probeRaw =
                                client.complete(
                                        LlmRequest.builder()
                                                .systemPrompt(
                                                        "You create safe, ordinary API reconnaissance requests. "
                                                                + "Never include attack payloads.")
                                                .userPrompt(
                                                        PromptTemplates.buildReconnaissancePrompt(
                                                                batchApis, targetUrl, reconMemo))
                                                .timeoutSeconds(
                                                        extension.getParam().getTimeoutSeconds())
                                                .temperature(0.0)
                                                .maxOutputTokens(
                                                        ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                                .build());
                        ImportResult probes = new LlmResponseParser().parse(probeRaw, targetUrl);
                        result.getSequences().addAll(probes.getSequences());
                        output(
                                "[llmscan] Baseline plan parsed: scenarios="
                                        + probes.getSequences().size()
                                        + ", requests="
                                        + probes.totalRequestCount()
                                        + ", rejected="
                                        + probes.getRejected().size());
                        for (RequestSequence sequence : probes.getSequences()) {
                            RequestSequence currentSequence = sequence;
                            String cacheSequenceName = currentSequence.getName();
                            List<String> repairEvidence = new ArrayList<>();
                            for (int attempt = 0; attempt <= 2; attempt++) {
                                List<String> attemptObservations = new ArrayList<>();
                                probeRequestsSent +=
                                        HistoryImporter.runSequence(
                                                currentSequence,
                                                new RequestCache(
                                                        entries ->
                                                                monitor.updateCache(
                                                                        cacheSequenceName,
                                                                        entries)),
                                                null,
                                                vulnType,
                                                null,
                                                extension.getParam().getTimeoutSeconds(),
                                                attemptObservations,
                                                true,
                                                probe.knowledge());
                                observations.addAll(attemptObservations);
                                repairEvidence.addAll(attemptObservations);
                                boolean failed =
                                        attemptObservations.stream()
                                                .anyMatch(item -> item.contains("probeFailure="));
                                if (!failed || attempt == 2) {
                                    if (failed) {
                                        output(
                                                "[llmscan] Baseline sequence "
                                                        + currentSequence.getName()
                                                        + " still failed after 2 repair attempts.");
                                    }
                                    break;
                                }
                                output(
                                        "[llmscan] Baseline request failed; asking LLM to repair sequence "
                                                + currentSequence.getName()
                                                + " (attempt "
                                                + (attempt + 1)
                                                + "/2)...");
                                boolean repairCreated = false;
                                for (int repairCall = 1; repairCall <= 2; repairCall++) {
                                    if (repairBudget[0] <= 0) {
                                        output(
                                                "[llmscan] Baseline repair budget exhausted; keeping tokens for attack rounds.");
                                        break;
                                    }
                                    repairBudget[0]--;
                                    String repairRaw =
                                            client.complete(
                                                    LlmRequest.builder()
                                                            .systemPrompt(
                                                                    "Repair ordinary API reconnaissance requests "
                                                                            + "from actual HTTP failures. Never create attack requests.")
                                                            .userPrompt(
                                                                    PromptTemplates
                                                                            .buildReconnaissanceRepairPrompt(
                                                                                    batchApis,
                                                                                    targetUrl,
                                                                                    currentSequence
                                                                                            .getName(),
                                                                                    PromptTemplates
                                                                                            .updateMemo(
                                                                                                    reconMemo,
                                                                                                    "REPAIR OBSERVATIONS:\n"
                                                                                                            + String
                                                                                                                    .join(
                                                                                                                            "\n",
                                                                                                                            repairEvidence))))
                                                            .timeoutSeconds(
                                                                    extension
                                                                            .getParam()
                                                                            .getTimeoutSeconds())
                                                            .temperature(0.0)
                                                            .maxOutputTokens(
                                                                    ScanOutputBudget
                                                                            .ATTACK_MAX_OUTPUT_TOKENS)
                                                            .build());
                                    ImportResult repaired =
                                            new LlmResponseParser().parse(repairRaw, targetUrl);
                                    if (repaired.getSequences().isEmpty()) {
                                        String rejection =
                                                repaired.getRejected().stream()
                                                        .limit(3)
                                                        .reduce(
                                                                (left, right) ->
                                                                        left + "; " + right)
                                                        .orElse(
                                                                "response did not contain a valid sequence");
                                        output(
                                                "[llmscan] Baseline repair response rejected ("
                                                        + repairRaw.length()
                                                        + " chars): "
                                                        + rejection);
                                        repairEvidence.add(
                                                "Previous repair response was rejected by the JSON parser: "
                                                        + rejection
                                                        + ". Return valid JSON matching the required sequence schema.");
                                        continue;
                                    }
                                    currentSequence = repaired.getSequences().get(0);
                                    result.getSequences().add(currentSequence);
                                    repairCreated = true;
                                    break;
                                }
                                if (!repairCreated) {
                                    output(
                                            "[llmscan] Baseline repair returned no valid sequence; "
                                                    + "moving on.");
                                    break;
                                }
                            }
                        }
                    }
                } catch (Exception baselineError) {
                    output(
                            "[llmscan] Round 1 stopped after an error; continuing to Round 2: "
                                    + baselineError.getMessage());
                    LOGGER.warn(
                            "Baseline reconnaissance failed; continuing with attack round",
                            baselineError);
                }
            String baselineObservations = String.join("\n\n", observations);
            observations.stream()
                    .filter(item -> item.contains("probeFailure="))
                    .forEach(item -> output("[llmscan] Baseline failure evidence:\n" + item));
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;

            String memo =
                    "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                            + authApiMemo
                            + (authMemoNote.isBlank() ? "" : " | " + authMemoNote);
            memo =
                    PromptTemplates.updateMemo(
                            memo, "BASELINE LIVE OBSERVATIONS:\n" + baselineObservations);
            monitor.updateMemo("Shared memo:\n" + memo);
            int imported = probeRequestsSent;
            List<MatchReport> confirmations = new ArrayList<>();
            if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
                OverpostProbeRunner.Outcome probes =
                        OverpostProbeRunner.run(
                                extractedApis,
                                targetUrl,
                                probe,
                                client,
                                confirmations,
                                extension.getParam().getTimeoutSeconds(),
                                null,
                                monitor::updateCache,
                                LlmScanApi::output);
                result.getSequences().addAll(probes.sequences());
                imported += probes.requests();
                if (!probes.memoFacts().isEmpty()) {
                    memo = PromptTemplates.updateMemo(memo, probes.memoFacts());
                    monitor.updateMemo("Shared memo:\n" + memo);
                }
            }
            java.util.Set<String> bolaTested = new java.util.LinkedHashSet<>();
            String bolaFacts = "";
            final int rounds = ScanOutputBudget.ATTACK_ROUNDS;
            for (int round = 1; round <= rounds; round++) {
                for (java.util.Map.Entry<String, String> chunk : tagChunks.entrySet()) {
                    String tag = chunk.getKey();
                    try {
                        String batchApis =
                                ApiTagChunker.filterProtectedOperations(
                                        chunk.getValue(), probe.isAuthenticated());
                        if ("[]".equals(batchApis)) {
                            output(
                                    "[llmscan] Attack batch skipped because auth is unavailable: "
                                            + tag);
                            continue;
                        }
                        output(
                                "[llmscan] Round "
                                        + (round + 1)
                                        + "/"
                                        + (rounds + 1)
                                        + ": attack iteration "
                                        + round
                                        + "/"
                                        + rounds
                                        + " tag="
                                        + tag
                                        + "...");
                        LlmRequest request =
                                LlmRequest.builder()
                                        .systemPrompt(
                                                PromptTemplates.getSystemPromptForVulnerability(
                                                        vulnType))
                                        .userPrompt(
                                                PromptTemplates.beforeMemo(
                                                        PromptTemplates.buildAttackRoundPrompt(
                                                                vulnType,
                                                                batchApis,
                                                                targetUrl,
                                                                ApiTagChunker.memoForBatch(
                                                                                memo, batchApis)
                                                                        + bolaFacts,
                                                                round,
                                                                rounds,
                                                                ScanOutputBudget
                                                                        .ATTACK_MAX_OUTPUT_TOKENS),
                                                        vulnType == VulnerabilityType.BOLA
                                                                ? BolaRoundFacts.focus(
                                                                        probe.knowledge(),
                                                                        bolaTested,
                                                                        batchApis,
                                                                        round,
                                                                        ScanOutputBudget
                                                                                .maxScenarios(
                                                                                        ScanOutputBudget
                                                                                                .ATTACK_MAX_OUTPUT_TOKENS))
                                                                : ""))
                                        .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                                        .temperature(0.0)
                                        .maxOutputTokens(
                                                ScanOutputBudget.attackCompletionLimit(
                                                        vulnType == VulnerabilityType.BOLA))
                                        .build();
                        String raw = client.complete(request);
                        output(
                                "[llmscan] Iteration "
                                        + round
                                        + " tag="
                                        + tag
                                        + " response ("
                                        + raw.length()
                                        + " chars):\n"
                                        + raw);
                        ImportResult iteration = new LlmResponseParser().parse(raw, targetUrl);
                        int dropped =
                                ScanOutputBudget.enforceScenarioLimit(
                                        iteration, ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS);
                        if (dropped > 0)
                            output(
                                    "[llmscan] Dropped "
                                            + dropped
                                            + " scenario(s) over budget for tag="
                                            + tag);
                        result.getSequences().addAll(iteration.getSequences());
                        result.getRejected().addAll(iteration.getRejected());
                        int requestsThisChunk = 0;
                        int priorConfirmations = confirmations.size();
                        List<String> attackObservations = new ArrayList<>();
                        for (RequestSequence seq : iteration.getSequences()) {
                            requestsThisChunk +=
                                    HistoryImporter.runSequence(
                                            seq,
                                            probe.newCache(
                                                    entries ->
                                                            monitor.updateCache(
                                                                    seq.getName(), entries)),
                                            confirmations,
                                            vulnType,
                                            client,
                                            extension.getParam().getTimeoutSeconds(),
                                            attackObservations,
                                            false,
                                            probe.knowledge());
                        }
                        imported += requestsThisChunk;
                        String facts =
                                "round="
                                        + round
                                        + ", tag="
                                        + tag
                                        + ", scenarios="
                                        + iteration.getSequences().size()
                                        + ", requestsSent="
                                        + requestsThisChunk
                                        + ", confirmations="
                                        + (confirmations.size() - priorConfirmations)
                                        + ", confirmed="
                                        + confirmations
                                                .subList(priorConfirmations, confirmations.size())
                                                .stream()
                                                .filter(MatchReport::isConfirmed)
                                                .count()
                                        + ", liveResults="
                                        + String.join(" | ", attackObservations);
                        if (vulnType == VulnerabilityType.BOLA) {
                            bolaFacts =
                                    BolaRoundFacts.build(
                                            iteration.getSequences(),
                                            probe.knowledge(),
                                            bolaTested,
                                            confirmations.subList(
                                                    priorConfirmations, confirmations.size()));
                            facts += bolaFacts;
                            output("[llmscan] BOLA memo for the next round:" + bolaFacts);
                        }
                        memo = PromptTemplates.updateMemo(memo, facts);
                        monitor.updateMemo("Shared memo:\n" + memo);
                        output(
                                "[llmscan] Shared memo updated after iteration "
                                        + round
                                        + " tag="
                                        + tag
                                        + ".");
                    } catch (Exception attackError) {
                        output(
                                "[llmscan] Attack iteration "
                                        + round
                                        + " tag="
                                        + tag
                                        + " failed; continuing: "
                                        + attackError.getMessage());
                        LOGGER.warn(
                                "Attack iteration {} tag {} failed; continuing scan",
                                round,
                                tag,
                                attackError);
                    }
                }
            }
            boolean vulnerabilityConfirmed =
                    confirmations.stream().anyMatch(MatchReport::isConfirmed);
            long pass = confirmations.stream().filter(MatchReport::isConfirmed).count();
            long fail = confirmations.size() - pass;
            int apiCount = extension.getParam().getUsableApiConfigs().size();
            int llmCalls = llmCallCount(client);

            if (client instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                rotating.getCallStats().forEach(stat -> output("[llmscan] LLM routing: " + stat));
            }

            output("[llmscan] ===== SUMMARY - BEGIN =====");
            output(
                    "[llmscan] summary: apis="
                            + apiCount
                            + " llmCalls="
                            + llmCalls
                            + " scenarios="
                            + result.getSequences().size()
                            + " verifications="
                            + confirmations.size()
                            + " pass="
                            + pass
                            + " fail="
                            + fail
                            + " confirmed="
                            + vulnerabilityConfirmed);
            output("[llmscan] ===== SUMMARY - END =====");

            long elapsedMs = System.currentTimeMillis() - startTime;
            output("[llmscan] Thời gian chạy: " + elapsedMs + " ms");
            monitor.markComplete();

            java.util.Map<String, String> values = new java.util.LinkedHashMap<>();
            values.put("imported", String.valueOf(imported));
            values.put("sequences", String.valueOf(result.getSequences().size()));
            values.put("rejected", String.valueOf(result.getRejected().size()));
            values.put("confirmed", String.valueOf(vulnerabilityConfirmed));
            return new ApiResponseSet<>("llmscanImport", values);

        } catch (Exception e) {
            if (monitorHolder[0] != null) monitorHolder[0].markComplete();
            LOGGER.error("API importFile action failed: {}", e.getMessage(), e);
            output("[llmscan] API import FAILED: " + e.getMessage());
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }
}
