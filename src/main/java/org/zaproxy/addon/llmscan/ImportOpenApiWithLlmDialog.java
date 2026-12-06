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
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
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

    // Chức năng: Trả về lựa chọn xác thực không dùng thông tin đăng nhập.
    private static String authModeNone() {
        return Constant.messages.getString("llmscan.dialog.auth.mode.none");
    }

    // Chức năng: Trả về lựa chọn xác thực bằng header.
    private static String authModeHeader() {
        return Constant.messages.getString("llmscan.dialog.auth.mode.header");
    }

    // Chức năng: Trả về lựa chọn xác thực bằng login curl.
    private static String authModeLogin() {
        return Constant.messages.getString("llmscan.dialog.auth.mode.login");
    }

    private final transient LlmScanParam param;
    private JButton pauseButton;
    private JButton stopButton;
    private JButton minimizeButton;
    private ScanControl scanControl;
    private boolean scanActive;

    // Authentication panel (custom component so only the selected mode's inputs show).
    private JComboBox<String> authModeCombo;
    private JTextArea authHeadersArea;
    private JTextArea authLoginCurlArea;
    private JTextArea authSampleArea;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
        super(
                View.getSingleton().getMainFrame(),
                "llmscan.dialog.title",
                new java.awt.Dimension(600, 400));
        this.param = param;
        setHideOnSave(false);
        init();
    }

    // Chức năng: Khởi tạo giao diện và thành phần tích hợp của addon.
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
        addCustomComponent(buildAuthPanel());
        addPadding();
    }

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    /**
     * A self-contained authentication panel: a mode selector plus a {@link java.awt.CardLayout}
     * that shows only the inputs for the selected mode (none / header(s) / login curl).
     */
    private javax.swing.JComponent buildAuthPanel() {
        authHeadersArea = new JTextArea(3, 40);
        authLoginCurlArea = new JTextArea(5, 40);
        authSampleArea = new JTextArea(3, 40);

        java.awt.CardLayout cards = new java.awt.CardLayout();
        javax.swing.JPanel cardPanel = new javax.swing.JPanel(cards);
        cardPanel.add(new javax.swing.JPanel(), authModeNone());
        cardPanel.add(
                labelled(authHeadersArea, "llmscan.dialog.auth.headers.label"), authModeHeader());
        javax.swing.JPanel loginCard = new javax.swing.JPanel(new java.awt.BorderLayout(0, 4));
        loginCard.add(
                labelled(authLoginCurlArea, "llmscan.dialog.auth.loginCurl.label"),
                java.awt.BorderLayout.NORTH);
        loginCard.add(
                labelled(authSampleArea, "llmscan.dialog.auth.sample.label"),
                java.awt.BorderLayout.CENTER);
        cardPanel.add(loginCard, authModeLogin());

        authModeCombo =
                new JComboBox<>(new String[] {authModeNone(), authModeHeader(), authModeLogin()});
        authModeCombo.addActionListener(
                e -> cards.show(cardPanel, (String) authModeCombo.getSelectedItem()));

        javax.swing.JPanel panel = new javax.swing.JPanel(new java.awt.BorderLayout(0, 4));
        javax.swing.JPanel top = new javax.swing.JPanel(new java.awt.BorderLayout(6, 0));
        top.add(
                new javax.swing.JLabel(
                        Constant.messages.getString("llmscan.dialog.auth.mode.label")),
                java.awt.BorderLayout.WEST);
        top.add(authModeCombo, java.awt.BorderLayout.CENTER);
        panel.add(top, java.awt.BorderLayout.NORTH);
        panel.add(cardPanel, java.awt.BorderLayout.CENTER);
        return panel;
    }

    // Chức năng: Tạo thành phần giao diện ghép nhãn với vùng nhập liệu.
    private static javax.swing.JComponent labelled(JTextArea area, String labelKey) {
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        javax.swing.JPanel wrap = new javax.swing.JPanel(new java.awt.BorderLayout(0, 2));
        wrap.add(
                new javax.swing.JLabel(Constant.messages.getString(labelKey)),
                java.awt.BorderLayout.NORTH);
        wrap.add(new javax.swing.JScrollPane(area), java.awt.BorderLayout.CENTER);
        return wrap;
    }

    // Chức năng: Trả về giá trị AuthConfig.
    private AuthConfig getAuthConfig() {
        String mode = (String) authModeCombo.getSelectedItem();
        if (authModeHeader().equals(mode)) {
            return AuthConfig.fromHeaderText(authHeadersArea.getText());
        }
        if (authModeLogin().equals(mode)) {
            return AuthConfig.login(authLoginCurlArea.getText(), authSampleArea.getText());
        }
        return AuthConfig.none();
    }

    // Chức năng: Kiểm tra dữ liệu hoặc bằng chứng theo quy tắc.
    @Override
    public String validateFields() {
        if (scanActive) {
            return Constant.messages.getString("llmscan.dialog.error.scanRunning");
        }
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

    // Chức năng: Trả về giá trị SaveButtonText.
    @Override
    public String getSaveButtonText() {
        return Constant.messages.getString("llmscan.dialog.start");
    }

    // Chức năng: Trả về giá trị ExtraButtons.
    @Override
    public JButton[] getExtraButtons() {
        if (pauseButton == null || stopButton == null) {
            //     minimizeButton = new
            // JButton(Constant.messages.getString("llmscan.dialog.minimize"));
            //     minimizeButton.setToolTipText(
            //             Constant.messages.getString("llmscan.dialog.minimize.tooltip"));
            //     minimizeButton.addActionListener(event -> minimize());
            pauseButton = new JButton(Constant.messages.getString("llmscan.dialog.pause"));
            pauseButton.setEnabled(false);
            pauseButton.addActionListener(event -> pauseScan());

            stopButton = new JButton(Constant.messages.getString("llmscan.dialog.stop"));
            stopButton.setEnabled(false);
            stopButton.addActionListener(event -> stopScan());
        }
        return new JButton[] {pauseButton, stopButton};
    }

    // Chức năng: Trả về giá trị SelectedVulnerability.
    private VulnerabilityType getSelectedVulnerability() {
        String selected = getStringValue(FIELD_VULNERABILITY);
        for (VulnerabilityType vt : VulnerabilityType.values()) {
            if (vt.getLabel().equals(selected)) {
                return vt;
            }
        }
        return VulnerabilityType.MASS_ASSIGNMENT;
    }

    // Chức năng: Nạp hoặc lưu cấu hình, dữ liệu.
    @Override
    public void save() {
        File file = new File(getStringValue(FIELD_FILE));
        String targetUrl = getStringValue(FIELD_TARGET_URL).trim();
        VulnerabilityType vulnType = getSelectedVulnerability();
        runImport(file, targetUrl, vulnType, getAuthConfig());
    }

    // Chức năng: Điều phối và thực hiện bước xử lý chính của pipeline.
    private void runImport(
            File file, String targetUrl, VulnerabilityType vulnType, AuthConfig auth) {
        scanActive = true;
        scanControl = new ScanControl();
        setScanControlsActive(true);
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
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
        final List<MatchReport> allConfirmations = new ArrayList<>();
        final int[] importedTotal = {0};
        ScanControl control = scanControl;
        SwingWorker<ImportResult, Void> worker =
                new SwingWorker<>() {

                    // Chức năng: Chạy tác vụ scan nền để không khóa giao diện Swing.
                    @Override
                    protected ImportResult doInBackground() throws Exception {
                        ImportResult combined = new ImportResult();
                        if (!control.awaitIfRunning()) return combined;
                        output("[llmscan] Reading OpenAPI spec...");
                        String specContent = Files.readString(file.toPath());

                        OpenApiExtractor extractor = new OpenApiExtractor();
                        String extractedApis = extractor.extract(specContent);
                        java.util.Map<String, String> tagChunks =
                                ApiTagChunker.batch(extractedApis);
                        String authApiMemo =
                                ApiTagChunker.describeAuthApis(
                                        extractedApis, vulnType == VulnerabilityType.BOLA);
                        output(
                                "[llmscan] Full OpenAPI operations="
                                        + new com.fasterxml.jackson.databind.ObjectMapper()
                                                .readTree(extractedApis)
                                                .size()
                                        + ", tags="
                                        + tagChunks.keySet()
                                        + ", chars="
                                        + extractedApis.length());
                        java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                                param.getUsableApiConfigs();
                        output(
                                "[llmscan] Số API LLM cấu hình: "
                                        + apis.size()
                                        + " (xoay vòng round-robin)");
                        LlmClient client = LlmClientFactory.createRotating(apis);
                        rotatingHolder[0] = client;

                        List<String> observations = new ArrayList<>();
                        int probeRequestsSent = 0;
                        int[] repairBudget = {ScanOutputBudget.BASELINE_REPAIR_CALLS};

                        if (!control.awaitIfRunning()) return combined;
                        BaselineProbe probe =
                                BaselineProbe.run(
                                        extractedApis,
                                        targetUrl,
                                        param.getTimeoutSeconds(),
                                        entries -> monitor.updateCache("recon", entries),
                                        control);
                        String authMemoNote =
                                Authenticator.apply(
                                        auth,
                                        probe,
                                        param.getTimeoutSeconds(),
                                        entries -> monitor.updateCache("auth", entries),
                                        ImportOpenApiWithLlmDialog::output,
                                        control);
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
                                output(
                                        "[llmscan] Round 1/4: generating non-attack baseline requests...");
                                for (java.util.Map.Entry<String, String> baselineChunk :
                                        tagChunks.entrySet()) {
                                    if (!control.awaitIfRunning()) return combined;
                                    String reconMemo =
                                            PromptTemplates.updateMemo(
                                                    "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                                                            + authApiMemo,
                                                    probe.describeSeededCache()
                                                            + probe.describeKnowledge()
                                                            + String.join("\n", observations));
                                    output(
                                            "[llmscan] Baseline reconnaissance tag="
                                                    + baselineChunk.getKey());
                                    String probeRaw =
                                            client.complete(
                                                    LlmRequest.builder()
                                                            .systemPrompt(
                                                                    "You create safe, ordinary API reconnaissance requests. "
                                                                            + "Never include attack payloads.")
                                                            .userPrompt(
                                                                    PromptTemplates
                                                                            .buildReconnaissancePrompt(
                                                                                    baselineChunk
                                                                                            .getValue(),
                                                                                    targetUrl,
                                                                                    reconMemo))
                                                            .timeoutSeconds(
                                                                    param.getTimeoutSeconds())
                                                            .temperature(0.0)
                                                            .maxOutputTokens(
                                                                    ScanOutputBudget
                                                                            .ATTACK_MAX_OUTPUT_TOKENS)
                                                            .build());
                                    ImportResult probes =
                                            new LlmResponseParser().parse(probeRaw, targetUrl);
                                    combined.getSequences().addAll(probes.getSequences());
                                    output(
                                            "[llmscan] Baseline plan parsed: scenarios="
                                                    + probes.getSequences().size()
                                                    + ", requests="
                                                    + probes.totalRequestCount()
                                                    + ", rejected="
                                                    + probes.getRejected().size());
                                    for (RequestSequence sequence : probes.getSequences()) {
                                        if (!control.awaitIfRunning()) return combined;
                                        RequestSequence currentSequence = sequence;
                                        String cacheSequenceName = currentSequence.getName();
                                        List<String> repairEvidence = new ArrayList<>();
                                        for (int attempt = 0; attempt <= 2; attempt++) {
                                            if (!control.awaitIfRunning()) return combined;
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
                                                            param.getTimeoutSeconds(),
                                                            attemptObservations,
                                                            true,
                                                            probe.knowledge(),
                                                            control);
                                            observations.addAll(attemptObservations);
                                            repairEvidence.addAll(attemptObservations);
                                            if (!control.awaitIfRunning()) return combined;
                                            boolean failed =
                                                    attemptObservations.stream()
                                                            .anyMatch(
                                                                    item ->
                                                                            item.contains(
                                                                                    "probeFailure="));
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
                                            for (int repairCall = 1;
                                                    repairCall <= 2;
                                                    repairCall++) {
                                                if (!control.awaitIfRunning()) return combined;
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
                                                                                                baselineChunk
                                                                                                        .getValue(),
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
                                                                                param
                                                                                        .getTimeoutSeconds())
                                                                        .temperature(0.0)
                                                                        .maxOutputTokens(
                                                                                ScanOutputBudget
                                                                                        .ATTACK_MAX_OUTPUT_TOKENS)
                                                                        .build());
                                                ImportResult repaired =
                                                        new LlmResponseParser()
                                                                .parse(repairRaw, targetUrl);
                                                if (repaired.getSequences().isEmpty()) {
                                                    String rejection =
                                                            repaired.getRejected().stream()
                                                                    .limit(3)
                                                                    .reduce(
                                                                            (left, right) ->
                                                                                    left + "; "
                                                                                            + right)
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
                                                combined.getSequences().add(currentSequence);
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
                                if (control.isStopped()) return combined;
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
                                .forEach(
                                        item ->
                                                output(
                                                        "[llmscan] Baseline failure evidence:\n"
                                                                + item));
                        baselineObservations =
                                probe.describeSeededCache()
                                        + probe.describeKnowledge()
                                        + baselineObservations;
                        output(
                                "[llmscan] Baseline observations captured: "
                                        + observations.size()
                                        + " request(s), "
                                        + baselineObservations.length()
                                        + " chars (sensitive fields redacted)");
                        String memo =
                                "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                                        + authApiMemo
                                        + (authMemoNote.isBlank() ? "" : " | " + authMemoNote);
                        memo =
                                PromptTemplates.updateMemo(
                                        memo,
                                        "BASELINE LIVE OBSERVATIONS:\n"
                                                + probe.describeSeededCache()
                                                + probe.describeKnowledge()
                                                + baselineObservations);
                        monitor.updateMemo("Shared memo:\n" + memo);
                        importedTotal[0] = probeRequestsSent;
                        if (vulnType == VulnerabilityType.MASS_ASSIGNMENT) {
                            OverpostProbeRunner.Outcome probes =
                                    OverpostProbeRunner.run(
                                            extractedApis,
                                            targetUrl,
                                            probe,
                                            client,
                                            allConfirmations,
                                            param.getTimeoutSeconds(),
                                            control,
                                            monitor::updateCache,
                                            ImportOpenApiWithLlmDialog::output);
                            combined.getSequences().addAll(probes.sequences());
                            importedTotal[0] += probes.requests();
                            if (!probes.memoFacts().isEmpty()) {
                                memo = PromptTemplates.updateMemo(memo, probes.memoFacts());
                                monitor.updateMemo("Shared memo:\n" + memo);
                            }
                        }
                        java.util.Set<String> bolaTested = new java.util.LinkedHashSet<>();
                        String bolaFacts = "";
                        final int rounds = ScanOutputBudget.ATTACK_ROUNDS;
                        for (int round = 1; round <= rounds; round++) {
                            if (!control.awaitIfRunning()) return combined;
                            for (java.util.Map.Entry<String, String> chunk : tagChunks.entrySet()) {
                                if (!control.awaitIfRunning()) return combined;
                                try {
                                    String tag = chunk.getKey();
                                    String batchApis =
                                            ApiTagChunker.filterProtectedOperations(
                                                    chunk.getValue(), probe.isAuthenticated());
                                    if ("[]".equals(batchApis)) {
                                        output(
                                                "[llmscan] Skipping protected batch without an authenticated session: "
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
                                                            PromptTemplates
                                                                    .getSystemPromptForVulnerability(
                                                                            vulnType))
                                                    .userPrompt(
                                                            PromptTemplates.beforeMemo(
                                                                    PromptTemplates
                                                                            .buildAttackRoundPrompt(
                                                                                    vulnType,
                                                                                    batchApis,
                                                                                    targetUrl,
                                                                                    ApiTagChunker
                                                                                                    .memoForBatch(
                                                                                                            memo,
                                                                                                            batchApis)
                                                                                            + bolaFacts,
                                                                                    round,
                                                                                    rounds,
                                                                                    ScanOutputBudget
                                                                                            .ATTACK_MAX_OUTPUT_TOKENS),
                                                                    vulnType
                                                                                    == VulnerabilityType
                                                                                            .BOLA
                                                                            ? BolaRoundFacts.focus(
                                                                                    probe
                                                                                            .knowledge(),
                                                                                    bolaTested,
                                                                                    batchApis,
                                                                                    round,
                                                                                    ScanOutputBudget
                                                                                            .maxScenarios(
                                                                                                    ScanOutputBudget
                                                                                                            .ATTACK_MAX_OUTPUT_TOKENS))
                                                                            : ""))
                                                    .timeoutSeconds(param.getTimeoutSeconds())
                                                    .temperature(0.0)
                                                    .maxOutputTokens(
                                                            ScanOutputBudget.attackCompletionLimit(
                                                                    vulnType
                                                                            == VulnerabilityType
                                                                                    .BOLA))
                                                    .build();
                                    String rawResponse = client.complete(request);
                                    output(
                                            "[llmscan] Iteration "
                                                    + round
                                                    + " tag="
                                                    + tag
                                                    + " response ("
                                                    + rawResponse.length()
                                                    + " chars):\n"
                                                    + rawResponse);
                                    ImportResult iteration =
                                            new LlmResponseParser().parse(rawResponse, targetUrl);
                                    output(
                                            "[llmscan] Iteration "
                                                    + round
                                                    + " tag="
                                                    + tag
                                                    + " parsed: scenarios="
                                                    + iteration.getSequences().size()
                                                    + ", requests="
                                                    + iteration.totalRequestCount()
                                                    + ", rejected="
                                                    + iteration.getRejected().size());
                                    iteration.getRejected().stream()
                                            .limit(3)
                                            .forEach(
                                                    reason ->
                                                            output(
                                                                    "[llmscan] Parse rejection: "
                                                                            + reason));
                                    int dropped =
                                            ScanOutputBudget.enforceScenarioLimit(
                                                    iteration,
                                                    ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS);
                                    if (dropped > 0)
                                        output(
                                                "[llmscan] Dropped "
                                                        + dropped
                                                        + " scenario(s) above output budget for tag="
                                                        + tag);
                                    combined.getSequences().addAll(iteration.getSequences());
                                    combined.getRejected().addAll(iteration.getRejected());
                                    int importedThisChunk = 0;
                                    int priorConfirmations = allConfirmations.size();
                                    List<String> attackObservations = new ArrayList<>();
                                    for (RequestSequence seq : iteration.getSequences()) {
                                        if (!control.awaitIfRunning()) return combined;
                                        importedThisChunk +=
                                                HistoryImporter.runSequence(
                                                        seq,
                                                        probe.newCache(
                                                                entries ->
                                                                        monitor.updateCache(
                                                                                seq.getName(),
                                                                                entries)),
                                                        allConfirmations,
                                                        vulnType,
                                                        client,
                                                        param.getTimeoutSeconds(),
                                                        attackObservations,
                                                        false,
                                                        probe.knowledge(),
                                                        control);
                                    }
                                    if (!control.awaitIfRunning()) return combined;
                                    importedTotal[0] += importedThisChunk;
                                    long confirmed =
                                            allConfirmations
                                                    .subList(
                                                            priorConfirmations,
                                                            allConfirmations.size())
                                                    .stream()
                                                    .filter(MatchReport::isConfirmed)
                                                    .count();
                                    String facts =
                                            "round="
                                                    + round
                                                    + ", tag="
                                                    + tag
                                                    + ", scenarios="
                                                    + iteration.getSequences().size()
                                                    + ", requestsSent="
                                                    + importedThisChunk
                                                    + ", confirmations="
                                                    + (allConfirmations.size() - priorConfirmations)
                                                    + ", confirmed="
                                                    + confirmed
                                                    + ", liveResults="
                                                    + String.join(" | ", attackObservations);
                                    if (vulnType == VulnerabilityType.BOLA) {
                                        bolaFacts =
                                                BolaRoundFacts.build(
                                                        iteration.getSequences(),
                                                        probe.knowledge(),
                                                        bolaTested,
                                                        allConfirmations.subList(
                                                                priorConfirmations,
                                                                allConfirmations.size()));
                                        facts += bolaFacts;
                                    }
                                    memo = PromptTemplates.updateMemo(memo, facts);
                                    monitor.updateMemo(
                                            "Shared memo:\n"
                                                    + memo
                                                    + "\n\nRound 1 request/response observations:\n"
                                                    + baselineObservations);
                                    output(
                                            "[llmscan] Shared memo updated after iteration "
                                                    + round
                                                    + " tag="
                                                    + tag
                                                    + ".");
                                } catch (Exception attackError) {
                                    if (control.isStopped()) return combined;
                                    output(
                                            "[llmscan] Attack iteration "
                                                    + round
                                                    + " tag="
                                                    + chunk.getKey()
                                                    + " failed; continuing: "
                                                    + attackError.getMessage());
                                    LOGGER.warn(
                                            "Attack iteration {} tag {} failed; continuing scan",
                                            round,
                                            chunk.getKey(),
                                            attackError);
                                }
                            }
                        }
                        return combined;
                    }

                    // Chức năng: Nhận kết quả tác vụ nền và cập nhật giao diện sau khi hoàn tất.
                    @Override
                    protected void done() {
                        try {
                            ImportResult result = get();
                            if (control.isStopped()) {
                                output("[llmscan] Scan stopped by user.");
                                monitor.markComplete();
                                return;
                            }
                            LlmClient verifyClient = rotatingHolder[0];
                            int imported = importedTotal[0];
                            List<MatchReport> confirmations = allConfirmations;
                            boolean vulnerabilityConfirmed =
                                    confirmations.stream().anyMatch(MatchReport::isConfirmed);
                            long pass =
                                    confirmations.stream().filter(MatchReport::isConfirmed).count();
                            long fail = confirmations.size() - pass;
                            int apiCount = param.getUsableApiConfigs().size();
                            int llmCalls = llmCallCount(verifyClient);

                            if (verifyClient
                                    instanceof
                                    org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                                rotating.getCallStats()
                                        .forEach(stat -> output("[llmscan] LLM routing: " + stat));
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

                            JOptionPane.showMessageDialog(
                                    ImportOpenApiWithLlmDialog.this,
                                    Constant.messages.getString(
                                                    "llmscan.dialog.summary",
                                                    imported,
                                                    result.getSequences().size(),
                                                    result.getRejected().size())
                                            + "\n"
                                            + Constant.messages.getString(
                                                    "llmscan.dialog.confirmation",
                                                    vulnerabilityConfirmed),
                                    "Import",
                                    vulnerabilityConfirmed
                                            ? JOptionPane.WARNING_MESSAGE
                                            : JOptionPane.INFORMATION_MESSAGE);
                        } catch (Exception e) {
                            monitor.markComplete();
                            if (control.isStopped()
                                    || e instanceof java.util.concurrent.CancellationException) {
                                output("[llmscan] Scan stopped by user.");
                                return;
                            }
                            LOGGER.error("Import failed: {}", e.getMessage(), e);
                            output("[llmscan] Import FAILED: " + e.getMessage());
                            JOptionPane.showMessageDialog(
                                    ImportOpenApiWithLlmDialog.this,
                                    e.getCause() != null
                                            ? e.getCause().getMessage()
                                            : e.getMessage(),
                                    "Error",
                                    JOptionPane.ERROR_MESSAGE);
                        } finally {
                            finishScan();
                        }
                    }
                };
        monitor.setStopAction(control::stop);
        worker.execute();
    }

    // Chức năng: Thu nhỏ monitor theo yêu cầu người dùng.
    /**
     * Hides the dialog and makes it non-modal so ZAP stays usable while the scan runs; the Import
     * menu item brings it back.
     */
    private void minimize() {
        setVisible(false);
        setModal(false);
    }

    // Chức năng: Điều khiển trạng thái hoạt động của thành phần.
    private void pauseScan() {
        if (!scanActive || scanControl == null || scanControl.isStopped()) return;
        boolean paused = scanControl.togglePaused();
        pauseButton.setText(
                Constant.messages.getString(
                        paused ? "llmscan.dialog.resume" : "llmscan.dialog.pause"));
        output(paused ? "[llmscan] Scan paused." : "[llmscan] Scan resumed.");
    }

    // Chức năng: Điều khiển trạng thái hoạt động của thành phần.
    private void stopScan() {
        if (!scanActive || scanControl == null) return;
        scanControl.stop();
        stopButton.setEnabled(false);
        pauseButton.setEnabled(false);
        stopButton.setText(Constant.messages.getString("llmscan.monitor.stopping"));
        output("[llmscan] Stopping scan after the current operation...");
    }

    // Chức năng: Cập nhật giá trị ScanControlsActive.
    private void setScanControlsActive(boolean active) {
        pauseButton.setEnabled(active);
        stopButton.setEnabled(active);
        pauseButton.setText(Constant.messages.getString("llmscan.dialog.pause"));
    }

    // Chức năng: Kết thúc UI trạng thái scan và bật lại các điều khiển.
    private void finishScan() {
        scanActive = false;
        setScanControlsActive(false);
    }

    // Chức năng: Ghi thông tin ra kênh log hoặc giao diện.
    private static void output(String message) {
        try {
            if (View.getSingleton() != null && View.getSingleton().getOutputPanel() != null) {
                View.getSingleton().getOutputPanel().append(message + "\n");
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
}
