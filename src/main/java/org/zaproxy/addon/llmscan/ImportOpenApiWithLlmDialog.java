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

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.SwingWorker;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.RequestCache;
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
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
 */
public class ImportOpenApiWithLlmDialog extends StandardFieldsDialog {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(ImportOpenApiWithLlmDialog.class);
    private static final String FIELD_FILE = "llmscan.dialog.file.label";
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";

    private final transient LlmScanParam param;

    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
        super(
                View.getSingleton().getMainFrame(),
                "llmscan.dialog.title",
                new java.awt.Dimension(600, 400));
        this.param = param;
        init();
    }

    private void init() {
        removeAllFields();
        addFileSelectField(FIELD_FILE, null, JFileChooser.FILES_ONLY, null);
        addTextField(FIELD_TARGET_URL, "https://");
        addComboField(
                FIELD_VULNERABILITY,
                Arrays.stream(VulnerabilityType.values())
                        .map(VulnerabilityType::getLabel)
                        .toArray(String[]::new),
                VulnerabilityType.MASS_ASSIGNMENT.getLabel());
        addPadding();
    }

    @Override
    public String validateFields() {
        String path = getStringValue(FIELD_FILE);
        if (path == null || path.isBlank()) {
            return Constant.messages.getString("llmscan.dialog.error.noFile");
        }
        String targetUrl = getStringValue(FIELD_TARGET_URL);
        if (targetUrl == null || targetUrl.isBlank()) {
            return Constant.messages.getString("llmscan.dialog.error.noTargetUrl");
        }
        if (!param.isConfigured()) {
            return Constant.messages.getString("llmscan.dialog.error.notConfigured");
        }
        return null;
    }

    private VulnerabilityType getSelectedVulnerability() {
        String selected = getStringValue(FIELD_VULNERABILITY);
        for (VulnerabilityType vt : VulnerabilityType.values()) {
            if (vt.getLabel().equals(selected)) {
                return vt;
            }
        }
        return VulnerabilityType.MASS_ASSIGNMENT;
    }

    @Override
    public void save() {
        File file = new File(getStringValue(FIELD_FILE));
        String targetUrl = getStringValue(FIELD_TARGET_URL).trim();
        VulnerabilityType vulnType = getSelectedVulnerability();
        runImport(file, targetUrl, vulnType);
    }

    private void runImport(File file, String targetUrl, VulnerabilityType vulnType) {
        long startTime = System.currentTimeMillis();
        output(
                "[llmscan] Starting import from: "
                        + file.getAbsolutePath()
                        + " | target: "
                        + targetUrl
                        + " | vulnerability: "
                        + vulnType);
        // Giữ rotating client dùng chung cho cả LLM lần 1 (sinh kịch bản) và LLM lần 2 (verify),
        // để các cuộc gọi LLM được xoay vòng (round-robin) qua danh sách này để tránh limit.
        final LlmClient[] rotatingHolder = new LlmClient[1];
        new SwingWorker<ImportResult, Void>() {

            @Override
            protected ImportResult doInBackground() throws Exception {
                output("[llmscan] Reading OpenAPI spec...");
                String specContent = Files.readString(file.toPath());

                OpenApiExtractor extractor = new OpenApiExtractor();
                String extractedApis = specContent; // extractor.extract(specContent);
                output("[llmscan] Extracted API endpoints: " + extractedApis.length() + " chars");

                String systemPrompt = PromptTemplates.getSystemPromptForVulnerability(vulnType);
                String userPrompt =
                        PromptTemplates.buildVulnerabilityPrompt(
                                vulnType, extractedApis, targetUrl);

                java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                        param.getUsableApiConfigs();
                output(
                        "[llmscan] Số API LLM cấu hình: "
                                + apis.size()
                                + " (xoay vòng round-robin)");
                LlmClient client = LlmClientFactory.createRotating(apis);
                rotatingHolder[0] = client;

                // endpoint/model/key sẽ do RotatingLlmClient điền theo vòng; giữ prompt + timeout.
                LlmRequest request =
                        LlmRequest.builder()
                                .systemPrompt(systemPrompt)
                                .userPrompt(userPrompt)
                                .timeoutSeconds(param.getTimeoutSeconds())
                                .temperature(0.0)
                                .build();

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

                // In TOÀN BỘ kết quả LLM lần 1 ra Output tab.
                output("[llmscan] LLM response received (" + rawResponse.length() + " chars).");
                output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - BEGIN =====");
                output(rawResponse);
                output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - END =====");
                return new LlmResponseParser().parse(rawResponse);
            }

            @Override
            protected void done() {
                try {
                    ImportResult result = get();
                    int imported = 0;
                    RequestCache cache = new RequestCache();
                    List<MatchReport> confirmations = new ArrayList<>();
                    LlmClient verifyClient = rotatingHolder[0];
                    for (RequestSequence seq : result.getSequences()) {
                        imported +=
                                HistoryImporter.importSequenceWithCache(
                                        seq,
                                        cache,
                                        confirmations,
                                        vulnType,
                                        verifyClient,
                                        param.getTimeoutSeconds());
                    }
                    boolean vulnerabilityConfirmed =
                            confirmations.stream().anyMatch(MatchReport::isConfirmed);
                    long pass = confirmations.stream().filter(MatchReport::isConfirmed).count();
                    long fail = confirmations.size() - pass;
                    int apiCount = param.getUsableApiConfigs().size();
                    int llmCalls = llmCallCount(verifyClient);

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

                    JOptionPane.showMessageDialog(
                            ImportOpenApiWithLlmDialog.this,
                            Constant.messages.getString(
                                            "llmscan.dialog.summary",
                                            imported,
                                            result.getSequences().size(),
                                            result.getRejected().size())
                                    + "\n"
                                    + Constant.messages.getString(
                                            "llmscan.dialog.confirmation", vulnerabilityConfirmed),
                            "Import",
                            vulnerabilityConfirmed
                                    ? JOptionPane.WARNING_MESSAGE
                                    : JOptionPane.INFORMATION_MESSAGE);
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
}
