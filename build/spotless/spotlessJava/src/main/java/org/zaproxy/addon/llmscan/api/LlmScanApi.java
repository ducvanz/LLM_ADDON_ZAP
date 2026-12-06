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
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.ExtensionLlmScan;
import org.zaproxy.addon.llmscan.PromptTemplates;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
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
    private static final String PARAM_PROMPT = "prompt";

    private final ExtensionLlmScan extension;

    public LlmScanApi(ExtensionLlmScan extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_IMPORT_FILE,
                        new String[] {PARAM_FILE},
                        new String[] {PARAM_PROMPT}));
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

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        if (!ACTION_IMPORT_FILE.equals(name)) {
            return super.handleApiAction(name, params);
        }
        try {
            File file = new File(params.getString(PARAM_FILE));
            LOGGER.info("API importFile action received for: {}", file.getAbsolutePath());
            output("[llmscan] API importFile: " + file.getAbsolutePath());
            String prompt = params.optString(PARAM_PROMPT, null);
            String specContent = Files.readString(file.toPath());
            LOGGER.info("OpenAPI spec size: {} chars", specContent.length());
            output("[llmscan] OpenAPI spec size: " + specContent.length() + " chars");

            OpenApiExtractor extractor = new OpenApiExtractor();
            String extractedApis = extractor.extract(specContent);
            LOGGER.info("Extracted API endpoints: {} chars", extractedApis.length());
            output("[llmscan] Extracted API endpoints: " + extractedApis.length() + " chars");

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
            output(
                    "[llmscan] API import completed: "
                            + imported
                            + " imported, "
                            + result.getSequences().size()
                            + " sequences, "
                            + result.getRejected().size()
                            + " rejected");

            java.util.Map<String, String> values = new java.util.LinkedHashMap<>();
            values.put("imported", String.valueOf(imported));
            values.put("sequences", String.valueOf(result.getSequences().size()));
            values.put("rejected", String.valueOf(result.getRejected().size()));
            return new ApiResponseSet<>("llmscanImport", values);

        } catch (Exception e) {
            LOGGER.error("API importFile action failed: {}", e.getMessage(), e);
            output("[llmscan] API import FAILED: " + e.getMessage());
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }
}
