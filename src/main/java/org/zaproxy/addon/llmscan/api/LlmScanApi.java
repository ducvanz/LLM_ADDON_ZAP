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
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
<<<<<<< HEAD
import java.util.ArrayList;
import java.util.List;
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.ExtensionLlmScan;
import org.zaproxy.addon.llmscan.PromptTemplates;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanMonitorFrame;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.AuthConfig;
import org.zaproxy.addon.llmscan.convert.Authenticator;
import org.zaproxy.addon.llmscan.convert.BaselineProbe;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.OverpostProbeRunner;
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
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanMonitorFrame;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.BaselineProbe;
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.ScanMonitorFrame;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import org.zaproxy.addon.llmscan.convert.RequestCache;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmClientFactory;
import org.zaproxy.addon.llmscan.llm.LlmRequest;
import org.zaproxy.addon.llmscan.llm.ScanOutputBudget;
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
=======
<<<<<<< HEAD
import org.zaproxy.addon.llmscan.parser.ApiTagChunker;
=======
import org.zaproxy.addon.llmscan.parser.ContextBudgetReducer;
<<<<<<< HEAD
=======
=======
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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
    private static final String PARAM_AUTH_HEADERS = "authHeaders";
    private static final String PARAM_LOGIN_CURL = "loginCurl";
    private static final String PARAM_LOGIN_SAMPLE = "loginSample";
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
=======
<<<<<<< HEAD
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
=======
<<<<<<< HEAD
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
=======
<<<<<<< HEAD
    private static final String PARAM_TARGET_URL = "targetUrl";
    private static final String PARAM_VULNERABILITY = "vulnerability";
=======
    private static final String PARAM_PROMPT = "prompt";
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    private final ExtensionLlmScan extension;

    public LlmScanApi(ExtensionLlmScan extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_IMPORT_FILE,
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {
                            PARAM_VULNERABILITY,
                            PARAM_AUTH_HEADERS,
                            PARAM_LOGIN_CURL,
                            PARAM_LOGIN_SAMPLE
                        }));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {PARAM_VULNERABILITY}));
=======
<<<<<<< HEAD
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {PARAM_VULNERABILITY}));
=======
<<<<<<< HEAD
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {PARAM_VULNERABILITY}));
=======
<<<<<<< HEAD
                        new String[] {PARAM_FILE, PARAM_TARGET_URL},
                        new String[] {PARAM_VULNERABILITY}));
=======
                        new String[] {PARAM_FILE},
                        new String[] {PARAM_PROMPT}));
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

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
    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        if (!ACTION_IMPORT_FILE.equals(name)) {
            return super.handleApiAction(name, params);
        }
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame[] monitorHolder = new ScanMonitorFrame[1];
=======
<<<<<<< HEAD
        long startTime = System.currentTimeMillis();
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        try {
            File file = new File(params.getString(PARAM_FILE));
            String targetUrl = params.getString(PARAM_TARGET_URL);
            String vulnName = params.optString(PARAM_VULNERABILITY, VulnerabilityType.BOLA.name());
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            AuthConfig auth =
                    AuthConfig.from(
                            params.optString(PARAM_AUTH_HEADERS, ""),
                            params.optString(PARAM_LOGIN_CURL, ""),
                            params.optString(PARAM_LOGIN_SAMPLE, ""));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
        try {
            File file = new File(params.getString(PARAM_FILE));
            LOGGER.info("API importFile action received for: {}", file.getAbsolutePath());
            output("[llmscan] API importFile: " + file.getAbsolutePath());
            String prompt = params.optString(PARAM_PROMPT, null);
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String specContent = Files.readString(file.toPath());
            LOGGER.info("OpenAPI spec size: {} chars", specContent.length());
            output("[llmscan] OpenAPI spec size: " + specContent.length() + " chars");

            OpenApiExtractor extractor = new OpenApiExtractor();
<<<<<<< HEAD
            String extractedApis = extractor.extract(specContent);
            java.util.Map<String, String> tagChunks = ApiTagChunker.batch(extractedApis);
            String authApiMemo =
                    ApiTagChunker.describeAuthApis(
                            extractedApis, vulnType == VulnerabilityType.BOLA);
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
            String extractedApis = extractor.extract(specContent);
            java.util.Map<String, String> tagChunks = ApiTagChunker.batch(extractedApis);
            String authApiMemo = ApiTagChunker.describeAuthApis(extractedApis);
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            LOGGER.info(
                    "Full OpenAPI operations={}, tags={}, chars={}",
                    new com.fasterxml.jackson.databind.ObjectMapper()
                            .readTree(extractedApis)
                            .size(),
                    tagChunks.keySet(),
                    extractedApis.length());
            output(
                    "[llmscan] Full API operations="
                            + new com.fasterxml.jackson.databind.ObjectMapper()
                                    .readTree(extractedApis)
                                    .size()
                            + ", tags="
                            + tagChunks.keySet()
                            + ", chars="
                            + extractedApis.length());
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
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
            ContextBudgetReducer.Result extraction =
                    extractor.extractForContext(
                            specContent, ContextBudgetReducer.DEFAULT_BUDGET_TOKENS);
            String extractedApis = extraction.getJson();
            LOGGER.info("API extraction: {}", extraction.getNote());
            output(
                    "[llmscan] Extraction: "
                            + extraction.getNote()
                            + " estimatedTokens="
                            + extraction.getOriginalTokens()
                            + " -> "
                            + extraction.getEstimatedTokens()
                            + " | chars="
                            + extractedApis.length());
<<<<<<< HEAD
=======
=======
            String extractedApis = extractor.extract(specContent);
            LOGGER.info("Extracted API endpoints: {} chars", extractedApis.length());
            output("[llmscan] Extracted API endpoints: " + extractedApis.length() + " chars");

<<<<<<< HEAD
            String systemPrompt = PromptTemplates.getSystemPromptForVulnerability(vulnType);
            String userPrompt =
                    PromptTemplates.buildVulnerabilityPrompt(vulnType, extractedApis, targetUrl);
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0

>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                    extension.getParam().getUsableApiConfigs();
            output("[llmscan] Số API LLM cấu hình: " + apis.size() + " (xoay vòng round-robin)");
            LlmClient client = LlmClientFactory.createRotating(apis);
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
            ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
            monitorHolder[0] = monitor;

            output("[llmscan] Starting two-phase reconnaissance and attack scan...");
            ImportResult result = new ImportResult();
            List<String> observations = new ArrayList<>();
            int probeRequestsSent = 0;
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
            int[] repairBudget = {ScanOutputBudget.BASELINE_REPAIR_CALLS};

            BaselineProbe probe =
                    BaselineProbe.run(
                            extractedApis,
                            targetUrl,
                            extension.getParam().getTimeoutSeconds(),
                            entries -> monitor.updateCache("recon", entries));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String authMemoNote =
                    Authenticator.apply(
                            auth,
                            probe,
                            extension.getParam().getTimeoutSeconds(),
                            entries -> monitor.updateCache("auth", entries),
                            LlmScanApi::output,
                            null);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
                                                                batchApis, targetUrl, reconMemo))
=======
<<<<<<< HEAD
                                                                batchApis, targetUrl, reconMemo))
=======
<<<<<<< HEAD
                                                                batchApis, targetUrl, reconMemo))
=======
<<<<<<< HEAD
                                                                batchApis, targetUrl, reconMemo))
=======
                                                                batchApis,
                                                                targetUrl,
                                                                reconMemo))
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
                    String probeRaw =
                            client.complete(
                                    LlmRequest.builder()
                                            .systemPrompt(
                                                    "You create safe, ordinary API reconnaissance requests. "
                                                            + "Never include attack payloads.")
                                            .userPrompt(
                                                    PromptTemplates.buildReconnaissancePrompt(
                                                            extractedApis, targetUrl))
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
                                                                    cacheSequenceName, entries)),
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
                                                                                extractedApis,
                                                                                targetUrl,
                                                                                currentSequence
                                                                                        .getName(),
                                                                                String.join(
                                                                                        "\n\n",
                                                                                        repairEvidence)))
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
                                                    .reduce((left, right) -> left + "; " + right)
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
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
            try {
                output("[llmscan] Round 1/4: generating non-attack baseline requests...");
                String probeRaw =
                        client.complete(
                                LlmRequest.builder()
                                        .systemPrompt(
                                                "You create safe, ordinary API reconnaissance requests. "
                                                        + "Never include attack payloads.")
                                        .userPrompt(
                                                PromptTemplates.buildReconnaissancePrompt(
                                                        extractedApis, targetUrl))
                                        .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                                        .temperature(0.0)
                                        .maxOutputTokens(ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                        .build());
                ImportResult probes = new LlmResponseParser().parse(probeRaw);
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
                                HistoryImporter.importSequenceWithCache(
                                        currentSequence,
                                        new RequestCache(
                                                entries ->
                                                        monitor.updateCache(
                                                                cacheSequenceName, entries)),
                                        null,
                                        vulnType,
                                        null,
                                        extension.getParam().getTimeoutSeconds(),
                                        attemptObservations,
                                        true);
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
                            String repairRaw =
                                    client.complete(
                                            LlmRequest.builder()
                                                    .systemPrompt(
                                                            "Repair ordinary API reconnaissance requests "
                                                                    + "from actual HTTP failures. Never create attack requests.")
                                                    .userPrompt(
                                                            PromptTemplates
                                                                    .buildReconnaissanceRepairPrompt(
                                                                            extractedApis,
                                                                            targetUrl,
                                                                            currentSequence
                                                                                    .getName(),
                                                                            String.join(
                                                                                    "\n\n",
                                                                                    repairEvidence)))
                                                    .timeoutSeconds(
                                                            extension
                                                                    .getParam()
                                                                    .getTimeoutSeconds())
                                                    .temperature(0.0)
                                                    .maxOutputTokens(
                                                            ScanOutputBudget
                                                                    .ATTACK_MAX_OUTPUT_TOKENS)
                                                    .build());
                            ImportResult repaired = new LlmResponseParser().parse(repairRaw);
                            if (repaired.getSequences().isEmpty()) {
                                String rejection =
                                        repaired.getRejected().stream()
                                                .limit(3)
                                                .reduce((left, right) -> left + "; " + right)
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
            } catch (Exception baselineError) {
                output(
                        "[llmscan] Round 1 stopped after an error; continuing to Round 2: "
                                + baselineError.getMessage());
                LOGGER.warn(
                        "Baseline reconnaissance failed; continuing with attack round",
                        baselineError);
            }
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String baselineObservations = String.join("\n\n", observations);
            observations.stream()
                    .filter(item -> item.contains("probeFailure="))
                    .forEach(item -> output("[llmscan] Baseline failure evidence:\n" + item));
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
            if (baselineObservations.length() > 12000) {
                baselineObservations = baselineObservations.substring(0, 12000);
            }
<<<<<<< HEAD
            baselineObservations =
                    probe.describeSeededCache() + probe.describeKnowledge() + baselineObservations;
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            output(
                    "[llmscan] Baseline observations captured: "
                            + observations.size()
                            + " request(s), "
                            + baselineObservations.length()
                            + " chars (sensitive fields redacted)");
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            String memo =
                    "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                            + authApiMemo
                            + (authMemoNote.isBlank() ? "" : " | " + authMemoNote);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
            String memo =
                    "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                            + authApiMemo;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            memo =
                    PromptTemplates.updateMemo(
                            memo, "BASELINE LIVE OBSERVATIONS:\n" + baselineObservations);
            monitor.updateMemo("Shared memo:\n" + memo);
            int imported = probeRequestsSent;
            List<MatchReport> confirmations = new ArrayList<>();
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
            final int rounds = ScanOutputBudget.ATTACK_ROUNDS;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            final int rounds = 1;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
                                        + "/"
                                        + (rounds + 1)
                                        + ": attack iteration "
=======
<<<<<<< HEAD
                                        + "/"
                                        + (rounds + 1)
                                        + ": attack iteration "
=======
<<<<<<< HEAD
                                        + "/"
                                        + (rounds + 1)
                                        + ": attack iteration "
=======
<<<<<<< HEAD
                                        + "/"
                                        + (rounds + 1)
                                        + ": attack iteration "
=======
                                        + "/4: attack iteration "
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
                                                PromptTemplates.buildAttackRoundPrompt(
                                                        vulnType,
                                                        batchApis,
                                                        targetUrl,
                                                        ApiTagChunker.memoForBatch(memo, batchApis),
                                                        round,
                                                        rounds,
                                                        ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS))
                                        .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                                        .temperature(0.0)
                                        .maxOutputTokens(ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
            String memo = "Round 1 baseline completed; use the live observations below.";
            monitor.updateMemo(
                    "Shared memo:\n"
                            + memo
                            + "\n\nRound 1 request/response observations:\n"
                            + baselineObservations);
            int imported = probeRequestsSent;
            List<MatchReport> confirmations = new ArrayList<>();
            final int rounds = 3;
            for (int round = 1; round <= rounds; round++) {
                try {
                    output(
                            "[llmscan] Round "
                                    + (round + 1)
                                    + "/4: attack iteration "
                                    + round
                                    + "/"
                                    + rounds
                                    + "...");
                    LlmRequest request =
                            LlmRequest.builder()
                                    .systemPrompt(
                                            PromptTemplates.getSystemPromptForVulnerability(
                                                    vulnType))
                                    .userPrompt(
                                            PromptTemplates.buildAttackRoundPrompt(
                                                    vulnType,
                                                    extractedApis,
                                                    targetUrl,
                                                    memo
                                                            + "\n\nBASELINE LIVE REQUEST/RESPONSE OBSERVATIONS:\n"
                                                            + baselineObservations,
                                                    round,
                                                    rounds,
                                                    ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS))
                                    .timeoutSeconds(extension.getParam().getTimeoutSeconds())
                                    .temperature(0.0)
                                    .maxOutputTokens(ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                    .build();
                    String raw = client.complete(request);
                    output(
                            "[llmscan] Iteration "
                                    + round
                                    + " response ("
                                    + raw.length()
                                    + " chars):\n"
                                    + raw);
<<<<<<< HEAD
                    ImportResult iteration = new LlmResponseParser().parse(raw, targetUrl);
=======
                    ImportResult iteration = new LlmResponseParser().parse(raw);
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                    output(
                            "[llmscan] Iteration "
                                    + round
                                    + " parsed: scenarios="
                                    + iteration.getSequences().size()
                                    + ", requests="
                                    + iteration.totalRequestCount()
                                    + ", rejected="
                                    + iteration.getRejected().size());
<<<<<<< HEAD
                    if (!iteration.getRejected().isEmpty()) {
=======
                    if (iteration.getSequences().isEmpty()) {
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                        iteration.getRejected().stream()
                                .limit(3)
                                .forEach(reason -> output("[llmscan] Parse rejection: " + reason));
                    }
                    int droppedScenarios =
                            ScanOutputBudget.enforceScenarioLimit(
                                    iteration, ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS);
                    if (droppedScenarios > 0) {
                        output(
                                "[llmscan] Iteration "
                                        + round
                                        + ": dropped "
                                        + droppedScenarios
                                        + " scenario(s) above the output-token budget.");
                    }
                    result.getSequences().addAll(iteration.getSequences());
                    result.getRejected().addAll(iteration.getRejected());
                    int requestsThisRound = 0;
                    int priorConfirmations = confirmations.size();
                    for (RequestSequence seq : iteration.getSequences()) {
                        requestsThisRound +=
<<<<<<< HEAD
                                HistoryImporter.runSequence(
                                        seq,
                                        probe.newCache(
=======
                                HistoryImporter.importSequenceWithCache(
                                        seq,
                                        new RequestCache(
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                                                entries ->
                                                        monitor.updateCache(
                                                                seq.getName(), entries)),
                                        confirmations,
                                        vulnType,
                                        client,
<<<<<<< HEAD
                                        extension.getParam().getTimeoutSeconds(),
                                        null,
                                        false,
                                        probe.knowledge());
=======
                                        extension.getParam().getTimeoutSeconds());
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                    }
                    imported += requestsThisRound;
                    String roundFacts =
                            "iteration="
                                    + round
                                    + ", scenarios="
                                    + iteration.getSequences().size()
                                    + ", requestsSent="
                                    + requestsThisRound
                                    + ", confirmations="
                                    + (confirmations.size() - priorConfirmations)
                                    + ", confirmed="
                                    + confirmations
                                            .subList(priorConfirmations, confirmations.size())
                                            .stream()
                                            .filter(MatchReport::isConfirmed)
                                            .count()
<<<<<<< HEAD
                                    + ", confirmedScenarios="
                                    + confirmations
                                            .subList(priorConfirmations, confirmations.size())
                                            .stream()
                                            .filter(MatchReport::isConfirmed)
                                            .map(MatchReport::getSequenceName)
                                            .distinct()
                                            .toList()
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                                    + ", scenarioNames="
                                    + iteration.getSequences().stream()
                                            .map(RequestSequence::getName)
                                            .limit(20)
                                            .toList();
<<<<<<< HEAD
                    memo = PromptTemplates.updateMemo(memo, roundFacts);
=======
                    try {
                        memo =
                                client.complete(
                                        LlmRequest.builder()
                                                .systemPrompt(PromptTemplates.MEMO_SYSTEM_PROMPT)
                                                .userPrompt(
                                                        PromptTemplates.buildMemoPrompt(
                                                                memo, roundFacts))
                                                .timeoutSeconds(
                                                        extension.getParam().getTimeoutSeconds())
                                                .temperature(0.0)
                                                .maxOutputTokens(256)
                                                .build());
                        if (memo.length() > 1600) memo = memo.substring(0, 1600);
                    } catch (Exception memoError) {
                        output(
                                "[llmscan] Memo update failed; retaining previous memo: "
                                        + memoError.getMessage());
                    }
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                    monitor.updateMemo(
                            "Shared memo:\n"
                                    + memo
                                    + "\n\nRound 1 request/response observations:\n"
                                    + baselineObservations);
                    output("[llmscan] Shared memo updated after iteration " + round + ".");
                } catch (Exception attackError) {
                    output(
                            "[llmscan] Attack iteration "
                                    + round
                                    + " failed; continuing with next iteration: "
                                    + attackError.getMessage());
                    LOGGER.warn("Attack iteration {} failed; continuing scan", round, attackError);
                }
<<<<<<< HEAD
=======
=======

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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            }
            boolean vulnerabilityConfirmed =
                    confirmations.stream().anyMatch(MatchReport::isConfirmed);
            long pass = confirmations.stream().filter(MatchReport::isConfirmed).count();
            long fail = confirmations.size() - pass;
            int apiCount = extension.getParam().getUsableApiConfigs().size();
            int llmCalls = llmCallCount(client);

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
            if (client instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                rotating.getCallStats().forEach(stat -> output("[llmscan] LLM routing: " + stat));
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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            output(
                    "[llmscan] API import completed: "
                            + imported
                            + " imported, "
                            + result.getSequences().size()
                            + " sequences, "
                            + result.getRejected().size()
                            + " rejected");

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
            long elapsedMs = System.currentTimeMillis() - startTime;
            output("[llmscan] Thời gian chạy: " + elapsedMs + " ms");
            monitor.markComplete();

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
            long elapsedMs = System.currentTimeMillis() - startTime;
            output("[llmscan] Thời gian chạy: " + elapsedMs + " ms");

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            java.util.Map<String, String> values = new java.util.LinkedHashMap<>();
            values.put("imported", String.valueOf(imported));
            values.put("sequences", String.valueOf(result.getSequences().size()));
            values.put("rejected", String.valueOf(result.getRejected().size()));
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
            values.put("confirmed", String.valueOf(vulnerabilityConfirmed));
            return new ApiResponseSet<>("llmscanImport", values);

        } catch (Exception e) {
            if (monitorHolder[0] != null) monitorHolder[0].markComplete();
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
            values.put("confirmed", String.valueOf(vulnerabilityConfirmed));
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
            return new ApiResponseSet<>("llmscanImport", values);

        } catch (Exception e) {
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            LOGGER.error("API importFile action failed: {}", e.getMessage(), e);
            output("[llmscan] API import FAILED: " + e.getMessage());
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }
}
