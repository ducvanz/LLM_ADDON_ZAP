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
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.ExtensionLlmScan;
import org.zaproxy.addon.llmscan.PromptTemplates;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.RequestCache;
=======
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmClientFactory;
import org.zaproxy.addon.llmscan.llm.LlmRequest;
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
<<<<<<< HEAD
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
=======
    private static final String PARAM_PROMPT = "prompt";
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411

    private final ExtensionLlmScan extension;

    public LlmScanApi(ExtensionLlmScan extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_IMPORT_FILE,
<<<<<<< HEAD
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {PARAM_VULNERABILITY}));
=======
                        new String[] {PARAM_FILE},
                        new String[] {PARAM_PROMPT}));
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
            }
        } catch (Exception e) {
            LOGGER.debug("Could not write to Output panel: {}", e.getMessage());
        }
    }

<<<<<<< HEAD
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

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        if (!ACTION_IMPORT_FILE.equals(name)) {
            return super.handleApiAction(name, params);
        }
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        try {
            File file = new File(params.getString(PARAM_FILE));
            String targetUrl = params.getString(PARAM_TARGET_URL);
            String vulnName = params.optString(PARAM_VULNERABILITY, VulnerabilityType.BOLA.name());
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
=======
        try {
            File file = new File(params.getString(PARAM_FILE));
            LOGGER.info("API importFile action received for: {}", file.getAbsolutePath());
            output("[llmscan] API importFile: " + file.getAbsolutePath());
            String prompt = params.optString(PARAM_PROMPT, null);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
            String specContent = Files.readString(file.toPath());
            LOGGER.info("OpenAPI spec size: {} chars", specContent.length());
            output("[llmscan] OpenAPI spec size: " + specContent.length() + " chars");

            OpenApiExtractor extractor = new OpenApiExtractor();
            String extractedApis = extractor.extract(specContent);
            LOGGER.info("Extracted API endpoints: {} chars", extractedApis.length());
            output("[llmscan] Extracted API endpoints: " + extractedApis.length() + " chars");

<<<<<<< HEAD
            String systemPrompt = PromptTemplates.getSystemPromptForVulnerability(vulnType);
            String userPrompt =
                    PromptTemplates.buildVulnerabilityPrompt(vulnType, extractedApis, targetUrl);

            java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                    extension.getParam().getUsableApiConfigs();
            output("[llmscan] Số API LLM cấu hình: " + apis.size() + " (xoay vòng round-robin)");
            LlmClient client = LlmClientFactory.createRotating(apis);

            // endpoint/model/key do RotatingLlmClient điền theo vòng; giữ prompt + timeout.
            LlmRequest request =
                    LlmRequest.builder()
                            .systemPrompt(systemPrompt)
                            .userPrompt(userPrompt)
                            .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                            .temperature(0.0)
                            .build();

            output("[llmscan] Calling LLM (lần 1 - sinh kịch bản, xoay vòng API)...");
            String raw = client.complete(request);
            LOGGER.info("LLM response received ({} chars), parsing...", raw.length());
            output("[llmscan] LLM response received (" + raw.length() + " chars), parsing...");
            // In TOÀN BỘ kết quả LLM lần 1 ra Output tab.
            output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - BEGIN =====");
            output(raw);
            output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - END =====");
            ImportResult result = new LlmResponseParser().parse(raw);

            int imported = 0;
            RequestCache cache = new RequestCache();
            List<MatchReport> confirmations = new ArrayList<>();
            for (RequestSequence seq : result.getSequences()) {
                imported +=
                        HistoryImporter.importSequenceWithCache(
                                seq,
                                cache,
                                confirmations,
                                vulnType,
                                client,
                                extension.getParam().getTimeoutSeconds());
            }
            boolean vulnerabilityConfirmed =
                    confirmations.stream().anyMatch(MatchReport::isConfirmed);
            long pass = confirmations.stream().filter(MatchReport::isConfirmed).count();
            long fail = confirmations.size() - pass;
            int apiCount = extension.getParam().getUsableApiConfigs().size();
            int llmCalls = llmCallCount(client);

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

            LOGGER.info(
                    "API import completed: {} imported, {} sequences, {} rejected, vulnerability confirmed = {}",
                    imported,
                    result.getSequences().size(),
                    result.getRejected().size(),
                    vulnerabilityConfirmed);
=======
            String userPrompt = PromptTemplates.buildExtractedPrompt(prompt, extractedApis);

            LlmRequest request =
                    LlmRequest.builder()
                            .endpoint(extension.getParam().getEndpoint())
                            .apiKey(extension.getParam().getApiKey())
                            .model(extension.getParam().getModel())
                            .systemPrompt(PromptTemplates.EXTRACTED_SYSTEM_PROMPT)
                            .userPrompt(userPrompt)
                            .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                            .build();

            LOGGER.info(
                    "Calling LLM at {} with model {}",
                    extension.getParam().getEndpoint(),
                    extension.getParam().getModel());
            output(
                    "[llmscan] Calling LLM at "
                            + extension.getParam().getEndpoint()
                            + " with model "
                            + extension.getParam().getModel());
            LlmClient client = LlmClientFactory.create();
            String raw = client.complete(request);
            LOGGER.info("LLM response received ({} chars), parsing...", raw.length());
            output("[llmscan] LLM response received (" + raw.length() + " chars), parsing...");
            ImportResult result = new LlmResponseParser().parse(raw);

            int imported = 0;
            for (RequestSequence seq : result.getSequences()) {
                imported += HistoryImporter.importSequence(seq);
            }

            LOGGER.info(
                    "API import completed: {} imported, {} sequences, {} rejected",
                    imported,
                    result.getSequences().size(),
                    result.getRejected().size());
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
            output(
                    "[llmscan] API import completed: "
                            + imported
                            + " imported, "
                            + result.getSequences().size()
                            + " sequences, "
                            + result.getRejected().size()
                            + " rejected");

<<<<<<< HEAD
            long elapsedMs = System.currentTimeMillis() - startTime;
            output("[llmscan] Thời gian chạy: " + elapsedMs + " ms");

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
            java.util.Map<String, String> values = new java.util.LinkedHashMap<>();
            values.put("imported", String.valueOf(imported));
            values.put("sequences", String.valueOf(result.getSequences().size()));
            values.put("rejected", String.valueOf(result.getRejected().size()));
<<<<<<< HEAD
            values.put("confirmed", String.valueOf(vulnerabilityConfirmed));
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
            return new ApiResponseSet<>("llmscanImport", values);

        } catch (Exception e) {
            LOGGER.error("API importFile action failed: {}", e.getMessage(), e);
            output("[llmscan] API import FAILED: " + e.getMessage());
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }
}
