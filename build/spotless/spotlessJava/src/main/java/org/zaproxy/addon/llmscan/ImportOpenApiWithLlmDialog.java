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
package org.zaproxy.addon.llmscan;

import java.awt.Dimension;
import java.io.File;
import java.nio.file.Files;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.SwingWorker;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmClientFactory;
import org.zaproxy.addon.llmscan.llm.LlmException;
import org.zaproxy.addon.llmscan.llm.LlmRequest;
import org.zaproxy.addon.llmscan.parser.LlmResponseParser;
import org.zaproxy.addon.llmscan.parser.OpenApiExtractor;
import org.zaproxy.addon.llmscan.parser.model.ImportResult;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;
import org.zaproxy.zap.view.StandardFieldsDialog;

/**
 * NOTE: {@code StandardFieldsDialog} is a standard ZAP dialog-building helper used across many
 * add-ons for simple field-based dialogs (file pickers, multiline text, etc). Its exact method
 * names (addFileSelectField / addMultilineField / getStringValue) can vary slightly between ZAP
 * versions - check against the ZAP core jar you build against.
 */
public class ImportOpenApiWithLlmDialog extends StandardFieldsDialog {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(ImportOpenApiWithLlmDialog.class);
    private static final String FIELD_FILE = "llmscan.dialog.file.label";
    private static final String FIELD_PROMPT = "llmscan.dialog.prompt.label";

    private final transient LlmScanParam param;

    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
        super(View.getSingleton().getMainFrame(), "llmscan.dialog.title", new Dimension(600, 520));
        this.param = param;
        init();
    }

    private void init() {
        removeAllFields();
        addFileSelectField(FIELD_FILE, null, JFileChooser.FILES_ONLY, null);
        // Pre-filled with the configured default template, but fully editable per import -
        // this IS the "custom prompt" the user controls every time.
        addMultilineField(
                FIELD_PROMPT,
                PromptTemplates.buildExtractedPrompt(
                        param.getUserPromptTemplate(), "{extracted_apis}"));
        addPadding();
    }

    @Override
    public String validateFields() {
        String path = getStringValue(FIELD_FILE);
        if (path == null || path.isBlank()) {
            return Constant.messages.getString("llmscan.dialog.error.noFile");
        }
        if (!param.isConfigured()) {
            return Constant.messages.getString("llmscan.dialog.error.notConfigured");
        }
        return null;
    }

    @Override
    public void save() {
        File file = new File(getStringValue(FIELD_FILE));
        String promptTemplate = getStringValue(FIELD_PROMPT);
        boolean hasSpec = promptTemplate != null && promptTemplate.contains("{spec}");
        runImport(file, promptTemplate, !hasSpec);
    }

    private void runImport(File file, String promptTemplate, Boolean extract) {
        LOGGER.info("Starting import from file: {}", file.getAbsolutePath());
        output("[llmscan] Starting import from: " + file.getAbsolutePath());
        new SwingWorker<ImportResult, Void>() {

            @Override
            protected ImportResult doInBackground() throws Exception {
                LOGGER.info("Reading OpenAPI spec from: {}", file.getAbsolutePath());
                output("[llmscan] Reading OpenAPI spec...");
                String specContent = Files.readString(file.toPath());
                LOGGER.info("OpenAPI spec size: {} chars", specContent.length());
                output("[llmscan] OpenAPI spec size: " + specContent.length() + " chars");
                output("[OPENAPI] log: " + specContent);

                String lastFile = specContent;
                if (extract) {
                    OpenApiExtractor extractor = new OpenApiExtractor();
                    String extractedApis = extractor.extract(specContent);
                    LOGGER.info("Extracted API endpoints: {} chars", extractedApis.length());
                    output("[llmscan] Extracted API endpoints: " + extractedApis);
                    lastFile = extractedApis;
                }

                String userPrompt = PromptTemplates.buildExtractedPrompt(promptTemplate, lastFile);

                LlmRequest request =
                        LlmRequest.builder()
                                .endpoint(param.getEndpoint())
                                .apiKey(param.getApiKey())
                                .model(param.getModel())
                                .systemPrompt(PromptTemplates.EXTRACTED_SYSTEM_PROMPT)
                                .userPrompt(userPrompt)
                                .timeoutSeconds(param.getTimeoutSeconds())
                                .temperature(0.0) // 0.3
                                .build();

                LOGGER.info(
                        "Calling LLM at {} with model {}", param.getEndpoint(), param.getModel());
                output(
                        "[llmscan] Calling LLM at "
                                + param.getEndpoint()
                                + " with model "
                                + param.getModel());
                LlmClient client = LlmClientFactory.create();
                String rawResponse;
                try {
                    rawResponse = client.complete(request);
                } catch (LlmException e) {
                    LOGGER.error("LLM call failed: {}", e.getMessage(), e);
                    output("[llmscan] LLM call FAILED: " + e.getMessage());
                    throw new RuntimeException(
                            Constant.messages.getString(
                                    "llmscan.dialog.error.llmCall", e.getMessage()),
                            e);
                }

                LOGGER.info("LLM response received, parsing...");
                output("[llmscan] LLM response received (" + rawResponse + " chars), parsing...");
                return new LlmResponseParser().parse(rawResponse);
            }

            @Override
            protected void done() {
                try {
                    ImportResult result = get();
                    int imported = 0;
                    for (RequestSequence seq : result.getSequences()) {
                        imported += HistoryImporter.importSequence(seq);
                    }
                    LOGGER.info(
                            "Import completed: {} imported, {} sequences, {} rejected",
                            imported,
                            result.getSequences().size(),
                            result.getRejected().size());
                    output(
                            "[llmscan] Import completed: "
                                    + imported
                                    + " imported, "
                                    + result.getSequences().size()
                                    + " sequences, "
                                    + result.getRejected().size()
                                    + " rejected");
                    JOptionPane.showMessageDialog(
                            ImportOpenApiWithLlmDialog.this,
                            Constant.messages.getString(
                                    "llmscan.dialog.summary",
                                    imported,
                                    result.getSequences().size(),
                                    result.getRejected().size()));
                } catch (Exception e) {
                    LOGGER.error("Import failed: {}", e.getMessage(), e);
                    output("[llmscan] Import FAILED: " + e.getMessage());
                    JOptionPane.showMessageDialog(
                            ImportOpenApiWithLlmDialog.this,
                            e.getCause() != null ? e.getCause().getMessage() : e.getMessage(),
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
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
}
