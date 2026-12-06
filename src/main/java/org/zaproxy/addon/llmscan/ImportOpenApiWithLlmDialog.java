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
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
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
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.JTextArea;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
import javax.swing.JButton;
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
import java.awt.Dimension;
import java.io.File;
import java.nio.file.Files;
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import javax.swing.SwingWorker;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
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
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.AuthConfig;
import org.zaproxy.addon.llmscan.convert.Authenticator;
import org.zaproxy.addon.llmscan.convert.BaselineProbe;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.OverpostProbeRunner;
import org.zaproxy.addon.llmscan.convert.RequestCache;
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
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.BaselineProbe;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.RequestCache;
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
import org.zaproxy.addon.llmscan.PromptTemplates.VulnerabilityType;
import org.zaproxy.addon.llmscan.confirm.MatchReport;
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
import org.zaproxy.addon.llmscan.convert.RequestCache;
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
import org.zaproxy.addon.llmscan.convert.HistoryImporter;
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
import org.zaproxy.addon.llmscan.llm.LlmClient;
import org.zaproxy.addon.llmscan.llm.LlmClientFactory;
import org.zaproxy.addon.llmscan.llm.LlmException;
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
import org.zaproxy.zap.view.StandardFieldsDialog;

/**
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
<<<<<<< HEAD
 * Import dialog: user picks an OpenAPI file, enters a target URL, and selects a vulnerability type.
 * The system and user prompts are hardcoded per vulnerability type - no custom prompt editing is
 * exposed.
=======
 * NOTE: {@code StandardFieldsDialog} is a standard ZAP dialog-building helper used across many
 * add-ons for simple field-based dialogs (file pickers, multiline text, etc). Its exact method
 * names (addFileSelectField / addMultilineField / getStringValue) can vary slightly between ZAP
 * versions - check against the ZAP core jar you build against.
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
 */
public class ImportOpenApiWithLlmDialog extends StandardFieldsDialog {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(ImportOpenApiWithLlmDialog.class);
    private static final String FIELD_FILE = "llmscan.dialog.file.label";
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
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";

    private static String authModeNone() {
        return Constant.messages.getString("llmscan.dialog.auth.mode.none");
    }

    private static String authModeHeader() {
        return Constant.messages.getString("llmscan.dialog.auth.mode.header");
    }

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

    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";

    private final transient LlmScanParam param;
    private JButton pauseButton;
    private JButton stopButton;
    private ScanControl scanControl;
    private boolean scanActive;

    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
=======
<<<<<<< HEAD
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";
=======
<<<<<<< HEAD
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";
=======
<<<<<<< HEAD
    private static final String FIELD_TARGET_URL = "llmscan.dialog.targetUrl.label";
    private static final String FIELD_VULNERABILITY = "llmscan.dialog.vulnerability.label";
=======
    private static final String FIELD_PROMPT = "llmscan.dialog.prompt.label";
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0

    private final transient LlmScanParam param;

    public ImportOpenApiWithLlmDialog(LlmScanParam param) {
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
        super(
                View.getSingleton().getMainFrame(),
                "llmscan.dialog.title",
                new java.awt.Dimension(600, 400));
<<<<<<< HEAD
        this.param = param;
        setHideOnSave(false);
=======
<<<<<<< HEAD
        this.param = param;
        setHideOnSave(false);
=======
<<<<<<< HEAD
        this.param = param;
        setHideOnSave(false);
=======
<<<<<<< HEAD
        this.param = param;
        setHideOnSave(false);
=======
<<<<<<< HEAD
        this.param = param;
        setHideOnSave(false);
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        super(View.getSingleton().getMainFrame(), "llmscan.dialog.title", new Dimension(600, 520));
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
        this.param = param;
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        init();
    }

    private void init() {
        removeAllFields();
        addFileSelectField(FIELD_FILE, null, JFileChooser.FILES_ONLY, null);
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
        addTextField(FIELD_TARGET_URL, "https://");
        addComboField(
                FIELD_VULNERABILITY,
                Arrays.stream(VulnerabilityType.values())
                        .map(VulnerabilityType::getLabel)
                        .toArray(String[]::new),
                VulnerabilityType.MASS_ASSIGNMENT.getLabel());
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
        addCustomComponent(buildAuthPanel());
        addPadding();
    }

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

    @Override
    public String validateFields() {
        if (scanActive) {
            return Constant.messages.getString("llmscan.dialog.error.scanRunning");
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
=======
=======
        // Pre-filled with the configured default template, but fully editable per import -
        // this IS the "custom prompt" the user controls every time.
        addMultilineField(
                FIELD_PROMPT,
                PromptTemplates.buildExtractedPrompt(
                        param.getUserPromptTemplate(), "{extracted_apis}"));
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
        addPadding();
    }

    @Override
    public String validateFields() {
<<<<<<< HEAD
        if (scanActive) {
            return Constant.messages.getString("llmscan.dialog.error.scanRunning");
        }
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        String path = getStringValue(FIELD_FILE);
        if (path == null || path.isBlank()) {
            return Constant.messages.getString("llmscan.dialog.error.noFile");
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
        String targetUrl = getStringValue(FIELD_TARGET_URL);
        if (targetUrl == null || targetUrl.isBlank()) {
            return Constant.messages.getString("llmscan.dialog.error.noTargetUrl");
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
        if (!param.isConfigured()) {
            return Constant.messages.getString("llmscan.dialog.error.notConfigured");
        }
        return null;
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
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    @Override
    public String getSaveButtonText() {
        return Constant.messages.getString("llmscan.dialog.start");
    }

    @Override
    public JButton[] getExtraButtons() {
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
        if (pauseButton == null || stopButton == null || minimizeButton == null) {
            minimizeButton = new JButton(Constant.messages.getString("llmscan.dialog.minimize"));
            minimizeButton.setToolTipText(
                    Constant.messages.getString("llmscan.dialog.minimize.tooltip"));
            minimizeButton.addActionListener(event -> minimize());
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        if (pauseButton == null || stopButton == null) {
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
            pauseButton = new JButton(Constant.messages.getString("llmscan.dialog.pause"));
            pauseButton.setEnabled(false);
            pauseButton.addActionListener(event -> pauseScan());

            stopButton = new JButton(Constant.messages.getString("llmscan.dialog.stop"));
            stopButton.setEnabled(false);
            stopButton.addActionListener(event -> stopScan());
        }
<<<<<<< HEAD
        return new JButton[] {minimizeButton, pauseButton, stopButton};
    }

=======
<<<<<<< HEAD
        return new JButton[] {minimizeButton, pauseButton, stopButton};
    }

=======
<<<<<<< HEAD
        return new JButton[] {minimizeButton, pauseButton, stopButton};
    }

=======
<<<<<<< HEAD
        return new JButton[] {minimizeButton, pauseButton, stopButton};
    }

=======
        return new JButton[] {pauseButton, stopButton};
    }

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
        runImport(file, targetUrl, vulnType, getAuthConfig());
    }

    private void runImport(
            File file, String targetUrl, VulnerabilityType vulnType, AuthConfig auth) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        runImport(file, targetUrl, vulnType);
    }

    private void runImport(File file, String targetUrl, VulnerabilityType vulnType) {
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        scanActive = true;
        scanControl = new ScanControl();
        setScanControlsActive(true);
        long startTime = System.currentTimeMillis();
        ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
        long startTime = System.currentTimeMillis();
<<<<<<< HEAD
        ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
=======
<<<<<<< HEAD
        ScanMonitorFrame monitor = new ScanMonitorFrame("llmscan live state");
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
        final List<MatchReport> allConfirmations = new ArrayList<>();
        final int[] importedTotal = {0};
        ScanControl control = scanControl;
        SwingWorker<ImportResult, Void> worker =
                new SwingWorker<>() {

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
<<<<<<< HEAD
                        String authApiMemo =
                                ApiTagChunker.describeAuthApis(
                                        extractedApis, vulnType == VulnerabilityType.BOLA);
=======
                        String authApiMemo = ApiTagChunker.describeAuthApis(extractedApis);
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
        final List<MatchReport> allConfirmations = new ArrayList<>();
        final int[] importedTotal = {0};
        ScanControl control = scanControl;
        SwingWorker<ImportResult, Void> worker = new SwingWorker<>() {

            @Override
            protected ImportResult doInBackground() throws Exception {
                ImportResult combined = new ImportResult();
                if (!control.awaitIfRunning()) return combined;
=======
<<<<<<< HEAD
        final List<MatchReport> allConfirmations = new ArrayList<>();
        final int[] importedTotal = {0};
=======
<<<<<<< HEAD
        final List<MatchReport> allConfirmations = new ArrayList<>();
        final int[] importedTotal = {0};
=======
=======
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
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
        new SwingWorker<ImportResult, Void>() {

            @Override
            protected ImportResult doInBackground() throws Exception {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                output("[llmscan] Reading OpenAPI spec...");
                String specContent = Files.readString(file.toPath());

                OpenApiExtractor extractor = new OpenApiExtractor();
<<<<<<< HEAD
                String extractedApis = extractor.extract(specContent);
                java.util.Map<String, String> tagChunks = ApiTagChunker.batch(extractedApis);
                String authApiMemo = ApiTagChunker.describeAuthApis(extractedApis);
                output(
                        "[llmscan] Full OpenAPI operations="
                                + new com.fasterxml.jackson.databind.ObjectMapper()
                                        .readTree(extractedApis)
                                        .size()
                                + ", tags="
                                + tagChunks.keySet()
                                + ", chars="
                                + extractedApis.length());
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                ContextBudgetReducer.Result extraction =
                        extractor.extractForContext(
                                specContent, ContextBudgetReducer.DEFAULT_BUDGET_TOKENS);
                String extractedApis = extraction.getJson();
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
                String extractedApis = specContent; // extractor.extract(specContent);
                output("[llmscan] Extracted API endpoints: " + extractedApis.length() + " chars");

                String systemPrompt = PromptTemplates.getSystemPromptForVulnerability(vulnType);
                String userPrompt =
                        PromptTemplates.buildVulnerabilityPrompt(
                                vulnType, extractedApis, targetUrl);
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0

>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                java.util.List<org.zaproxy.addon.llmscan.llm.LlmApiConfig> apis =
                        param.getUsableApiConfigs();
                output(
                        "[llmscan] Số API LLM cấu hình: "
                                + apis.size()
                                + " (xoay vòng round-robin)");
                LlmClient client = LlmClientFactory.createRotating(apis);
                rotatingHolder[0] = client;

<<<<<<< HEAD
=======
<<<<<<< HEAD
                ImportResult combined = new ImportResult();
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                List<String> observations = new ArrayList<>();
                int probeRequestsSent = 0;
                int[] repairBudget = {ScanOutputBudget.BASELINE_REPAIR_CALLS};

<<<<<<< HEAD
                if (!control.awaitIfRunning()) return combined;
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                BaselineProbe probe =
                        BaselineProbe.run(
                                extractedApis,
                                targetUrl,
                                param.getTimeoutSeconds(),
<<<<<<< HEAD
                                entries -> monitor.updateCache("recon", entries),
                                control);
=======
                                entries -> monitor.updateCache("recon", entries));
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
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
                                                    .timeoutSeconds(param.getTimeoutSeconds())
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
                                                            item -> item.contains("probeFailure="));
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
                                                                        param.getTimeoutSeconds())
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
                                                .timeoutSeconds(param.getTimeoutSeconds())
                                                .temperature(0.0)
                                                .maxOutputTokens(
                                                        ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                                .build());
                        ImportResult probes = new LlmResponseParser().parse(probeRaw, targetUrl);
                        combined.getSequences().addAll(probes.getSequences());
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
                                                param.getTimeoutSeconds(),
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
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
                                                            .timeoutSeconds(
                                                                    param.getTimeoutSeconds())
                                                            .temperature(0.0)
                                                            .maxOutputTokens(
                                                                    ScanOutputBudget
                                                                            .ATTACK_MAX_OUTPUT_TOKENS)
                                                            .build());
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
                                                            PromptTemplates.buildAttackRoundPrompt(
                                                                    vulnType,
                                                                    batchApis,
                                                                    targetUrl,
                                                                    ApiTagChunker.memoForBatch(
                                                                            memo, batchApis),
                                                                    round,
                                                                    rounds,
                                                                    ScanOutputBudget
                                                                            .ATTACK_MAX_OUTPUT_TOKENS))
                                                    .timeoutSeconds(param.getTimeoutSeconds())
                                                    .temperature(0.0)
                                                    .maxOutputTokens(
                                                            ScanOutputBudget
                                                                    .ATTACK_MAX_OUTPUT_TOKENS)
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
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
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
                                    combined.getSequences().add(currentSequence);
                                    repairCreated = true;
                                    break;
                                }
                                if (!repairCreated) {
                                    output(
                                            "[llmscan] Baseline repair returned no valid sequence; "
                                                    + "moving on.");
                                    break;
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                                }
                            }
                        }
                    } catch (Exception baselineError) {
<<<<<<< HEAD
                        if (control.isStopped()) return combined;
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                        output(
                                "[llmscan] Round 1 stopped after an error; continuing to Round 2: "
                                        + baselineError.getMessage());
                        LOGGER.warn(
                                "Baseline reconnaissance failed; continuing with attack round",
                                baselineError);
                    }
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
                ImportResult combined = new ImportResult();
                List<String> observations = new ArrayList<>();
                int probeRequestsSent = 0;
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
                                            .timeoutSeconds(param.getTimeoutSeconds())
                                            .temperature(0.0)
                                            .maxOutputTokens(
                                                    ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                            .build());
                    ImportResult probes = new LlmResponseParser().parse(probeRaw);
                    combined.getSequences().addAll(probes.getSequences());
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
                                            param.getTimeoutSeconds(),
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
                                                        .timeoutSeconds(param.getTimeoutSeconds())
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
                String baselineObservations = String.join("\n\n", observations);
                observations.stream()
                        .filter(item -> item.contains("probeFailure="))
                        .forEach(item -> output("[llmscan] Baseline failure evidence:\n" + item));
<<<<<<< HEAD
=======
                if (baselineObservations.length() > 12000) {
                    baselineObservations = baselineObservations.substring(0, 12000);
                }
<<<<<<< HEAD
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                baselineObservations =
                        probe.describeSeededCache()
                                + probe.describeKnowledge()
                                + baselineObservations;
<<<<<<< HEAD
=======
=======
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                output(
                        "[llmscan] Baseline observations captured: "
                                + observations.size()
                                + " request(s), "
                                + baselineObservations.length()
                                + " chars (sensitive fields redacted)");
<<<<<<< HEAD
                String memo =
                        "AUTH ENDPOINTS (exact extracted method/path/schema; reusable across all tags): "
                                + authApiMemo;
                memo =
                        PromptTemplates.updateMemo(
                                memo,
                                "BASELINE LIVE OBSERVATIONS:\n"
                                        + probe.describeSeededCache()
                                        + probe.describeKnowledge()
                                        + baselineObservations);
                monitor.updateMemo("Shared memo:\n" + memo);
                importedTotal[0] = probeRequestsSent;
                final int rounds = 1;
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
                                            + "/4: attack iteration "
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
                                                            ScanOutputBudget
                                                                    .ATTACK_MAX_OUTPUT_TOKENS))
                                            .timeoutSeconds(param.getTimeoutSeconds())
                                            .temperature(0.0)
                                            .maxOutputTokens(
                                                    ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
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
=======
                String memo = "Round 1 baseline completed; use the live observations below.";
                monitor.updateMemo(
                        "Shared memo:\n"
                                + memo
                                + "\n\nRound 1 request/response observations:\n"
                                + baselineObservations);
                importedTotal[0] = probeRequestsSent;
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
                                        .timeoutSeconds(param.getTimeoutSeconds())
                                        .temperature(0.0)
                                        .maxOutputTokens(ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS)
                                        .build();
                        String rawResponse = client.complete(request);
                        output(
                                "[llmscan] Iteration "
                                        + round
                                        + " response ("
                                        + rawResponse.length()
                                        + " chars):\n"
                                        + rawResponse);
<<<<<<< HEAD
                        ImportResult iteration =
                                new LlmResponseParser().parse(rawResponse, targetUrl);
=======
                        ImportResult iteration = new LlmResponseParser().parse(rawResponse);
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
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                            iteration.getRejected().stream()
                                    .limit(3)
                                    .forEach(
                                            reason ->
                                                    output("[llmscan] Parse rejection: " + reason));
<<<<<<< HEAD
                            int dropped =
                                    ScanOutputBudget.enforceScenarioLimit(
                                            iteration, ScanOutputBudget.ATTACK_MAX_OUTPUT_TOKENS);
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
                                                                        seq.getName(), entries)),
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
                                            .subList(priorConfirmations, allConfirmations.size())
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
=======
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
                        combined.getSequences().addAll(iteration.getSequences());
                        combined.getRejected().addAll(iteration.getRejected());
                        int importedThisRound = 0;
                        int priorConfirmations = allConfirmations.size();
                        for (RequestSequence seq : iteration.getSequences()) {
                            importedThisRound +=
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
                                            allConfirmations,
                                            vulnType,
                                            client,
<<<<<<< HEAD
                                            param.getTimeoutSeconds(),
                                            null,
                                            false,
                                            probe.knowledge());
=======
                                            param.getTimeoutSeconds());
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
                        }
                        importedTotal[0] += importedThisRound;
                        String roundFacts =
                                "iteration="
                                        + round
                                        + ", scenarios="
                                        + iteration.getSequences().size()
                                        + ", requestsSent="
                                        + importedThisRound
                                        + ", confirmations="
                                        + (allConfirmations.size() - priorConfirmations)
                                        + ", confirmed="
                                        + allConfirmations
                                                .subList(
                                                        priorConfirmations, allConfirmations.size())
                                                .stream()
                                                .filter(MatchReport::isConfirmed)
                                                .count()
<<<<<<< HEAD
                                        + ", confirmedScenarios="
                                        + allConfirmations
                                                .subList(
                                                        priorConfirmations, allConfirmations.size())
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
                                                    .systemPrompt(
                                                            PromptTemplates.MEMO_SYSTEM_PROMPT)
                                                    .userPrompt(
                                                            PromptTemplates.buildMemoPrompt(
                                                                    memo, roundFacts))
                                                    .timeoutSeconds(param.getTimeoutSeconds())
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
                        LOGGER.warn(
                                "Attack iteration {} failed; continuing scan", round, attackError);
                    }
                }
                return combined;
<<<<<<< HEAD
=======
=======
                // endpoint/model/key sẽ do RotatingLlmClient điền theo vòng; giữ prompt + timeout.
                LlmRequest request =
                        LlmRequest.builder()
                                .systemPrompt(systemPrompt)
                                .userPrompt(userPrompt)
                                .timeoutSeconds(param.getTimeoutSeconds())
                                .temperature(0.0)
                                .build();

=======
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
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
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

<<<<<<< HEAD
                // In TOÀN BỘ kết quả LLM lần 1 ra Output tab.
                output("[llmscan] LLM response received (" + rawResponse.length() + " chars).");
                output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - BEGIN =====");
                output(rawResponse);
                output("[llmscan] ===== LLM raw response (lần 1 - sinh kịch bản) - END =====");
=======
                LOGGER.info("LLM response received, parsing...");
                output("[llmscan] LLM response received (" + rawResponse + " chars), parsing...");
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                return new LlmResponseParser().parse(rawResponse);
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
            }

            @Override
            protected void done() {
                try {
                    ImportResult result = get();
<<<<<<< HEAD
                    if (control.isStopped()) {
                        output("[llmscan] Scan stopped by user.");
                        monitor.markComplete();
                        return;
                    }
                    LlmClient verifyClient = rotatingHolder[0];
                    int imported = importedTotal[0];
                    List<MatchReport> confirmations = allConfirmations;
=======
<<<<<<< HEAD
                    LlmClient verifyClient = rotatingHolder[0];
                    int imported = importedTotal[0];
                    List<MatchReport> confirmations = allConfirmations;
=======
<<<<<<< HEAD
                    LlmClient verifyClient = rotatingHolder[0];
                    int imported = importedTotal[0];
                    List<MatchReport> confirmations = allConfirmations;
=======
                    int imported = 0;
<<<<<<< HEAD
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
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                    boolean vulnerabilityConfirmed =
                            confirmations.stream().anyMatch(MatchReport::isConfirmed);
                    long pass = confirmations.stream().filter(MatchReport::isConfirmed).count();
                    long fail = confirmations.size() - pass;
                    int apiCount = param.getUsableApiConfigs().size();
                    int llmCalls = llmCallCount(verifyClient);

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                    if (verifyClient
                            instanceof org.zaproxy.addon.llmscan.llm.RotatingLlmClient rotating) {
                        rotating.getCallStats()
                                .forEach(stat -> output("[llmscan] LLM routing: " + stat));
                    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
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
<<<<<<< HEAD
                    monitor.markComplete();
=======
<<<<<<< HEAD
                    monitor.markComplete();
=======
<<<<<<< HEAD
                    monitor.markComplete();
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40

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
<<<<<<< HEAD
                } catch (Exception e) {
                    monitor.markComplete();
                    if (control.isStopped()
                            || e instanceof java.util.concurrent.CancellationException) {
                        output("[llmscan] Scan stopped by user.");
                        return;
                    }
=======
<<<<<<< HEAD
                } catch (Exception e) {
                    monitor.markComplete();
=======
<<<<<<< HEAD
                } catch (Exception e) {
                    monitor.markComplete();
=======
=======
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
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
                } catch (Exception e) {
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
                    LOGGER.error("Import failed: {}", e.getMessage(), e);
                    output("[llmscan] Import FAILED: " + e.getMessage());
                    JOptionPane.showMessageDialog(
                            ImportOpenApiWithLlmDialog.this,
                            e.getCause() != null ? e.getCause().getMessage() : e.getMessage(),
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
<<<<<<< HEAD
                } finally {
                    finishScan();
                }
            }
        };
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
        monitor.setStopAction(control::stop);
        worker.execute();
    }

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
    /**
     * Hides the dialog and makes it non-modal so ZAP stays usable while the scan runs; the Import
     * menu item brings it back.
     */
    private void minimize() {
        setVisible(false);
        setModal(false);
    }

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
    private void pauseScan() {
        if (!scanActive || scanControl == null || scanControl.isStopped()) return;
        boolean paused = scanControl.togglePaused();
        pauseButton.setText(
                Constant.messages.getString(
                        paused ? "llmscan.dialog.resume" : "llmscan.dialog.pause"));
        output(paused ? "[llmscan] Scan paused." : "[llmscan] Scan resumed.");
    }

    private void stopScan() {
        if (!scanActive || scanControl == null) return;
        scanControl.stop();
        stopButton.setEnabled(false);
        pauseButton.setEnabled(false);
        stopButton.setText(Constant.messages.getString("llmscan.monitor.stopping"));
        output("[llmscan] Stopping scan after the current operation...");
    }

    private void setScanControlsActive(boolean active) {
        pauseButton.setEnabled(active);
        stopButton.setEnabled(active);
        pauseButton.setText(Constant.messages.getString("llmscan.dialog.pause"));
    }

    private void finishScan() {
        scanActive = false;
        setScanControlsActive(false);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
                }
            }
        }.execute();
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
}
