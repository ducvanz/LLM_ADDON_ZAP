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

import java.awt.GridBagLayout;
import javax.swing.JLabel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.zap.view.LayoutHelper;

/**
 * NOTE: {@code LayoutHelper} / {@code AbstractParamPanel} are standard ZAP UI helper classes used
 * by most add-ons' options screens; exact package/method names can shift slightly between ZAP
 * versions - check against the ZAP core jar you build against if this does not compile as-is.
 */
public class OptionsLlmScanPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final JTextField endpointField = new JTextField();
    private final JTextField modelField = new JTextField();
    private final JPasswordField apiKeyField = new JPasswordField();
    private final JSpinner timeoutSpinner = new JSpinner(new SpinnerNumberModel(90, 5, 600, 5));
    private final JTextArea promptArea = new JTextArea(8, 40);

    public OptionsLlmScanPanel() {
        super();
        setName(Constant.messages.getString("llmscan.options.title"));
        setLayout(new GridBagLayout());

        int row = 0;
        add(
                new JLabel(Constant.messages.getString("llmscan.options.endpoint.label")),
                LayoutHelper.getGBC(0, row, 1, 0));
        add(endpointField, LayoutHelper.getGBC(1, row++, 1, 1.0));

        add(
                new JLabel(Constant.messages.getString("llmscan.options.model.label")),
                LayoutHelper.getGBC(0, row, 1, 0));
        add(modelField, LayoutHelper.getGBC(1, row++, 1, 1.0));

        add(
                new JLabel(Constant.messages.getString("llmscan.options.apikey.label")),
                LayoutHelper.getGBC(0, row, 1, 0));
        add(apiKeyField, LayoutHelper.getGBC(1, row++, 1, 1.0));

        add(
                new JLabel(Constant.messages.getString("llmscan.options.timeout.label")),
                LayoutHelper.getGBC(0, row, 1, 0));
        add(timeoutSpinner, LayoutHelper.getGBC(1, row++, 1, 0));

        add(
                new JLabel(Constant.messages.getString("llmscan.options.prompt.label")),
                LayoutHelper.getGBC(0, row++, 2, 1.0));
        promptArea.setLineWrap(true);
        promptArea.setWrapStyleWord(true);
        add(new JScrollPane(promptArea), LayoutHelper.getGBC(0, row++, 2, 1.0, 1.0));
    }

    @Override
    public void initParam(Object mainOptions) {
        LlmScanParam param = ((OptionsParam) mainOptions).getParamSet(LlmScanParam.class);
        endpointField.setText(param.getEndpoint());
        modelField.setText(param.getModel());
        apiKeyField.setText(param.getApiKey());
        timeoutSpinner.setValue(param.getTimeoutSeconds());
        promptArea.setText(param.getUserPromptTemplate());
    }

    @Override
    public void validateParam(Object mainOptions) {
        LlmScanParam param = ((OptionsParam) mainOptions).getParamSet(LlmScanParam.class);
        if (endpointField.getText().isBlank()) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("llmscan.options.error.endpointEmpty"));
        }
        if (modelField.getText().isBlank()) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("llmscan.options.error.modelEmpty"));
        }
        if (apiKeyField.getPassword().length == 0) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("llmscan.options.error.apikeyEmpty"));
        }
    }

    @Override
    public void saveParam(Object mainOptions) {
        LlmScanParam param = ((OptionsParam) mainOptions).getParamSet(LlmScanParam.class);
        param.setEndpoint(endpointField.getText());
        param.setModel(modelField.getText());
        param.setApiKey(new String(apiKeyField.getPassword()));
        param.setTimeoutSeconds((Integer) timeoutSpinner.getValue());
        param.setUserPromptTemplate(promptArea.getText());
    }

    @Override
    public String getHelpIndex() {
        return "llmscan.options";
    }
}
