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

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.addon.llmscan.llm.LlmApiConfig;
import org.zaproxy.zap.view.LayoutHelper;

/**
 * Options panel cho phép nhập số lượng API tùy ý. Mỗi API gồm endpoint + model + key. Khi chạy, các
 * cuộc gọi LLM được xoay vòng (round-robin) qua danh sách này để tránh limit.
 */
public class OptionsLlmScanPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final JSpinner timeoutSpinner = new JSpinner(new SpinnerNumberModel(90, 5, 600000, 5));
    private final JPanel apisPanel = new JPanel();
    private final List<ApiRow> rows = new ArrayList<>();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public OptionsLlmScanPanel() {
        super();
        setName(Constant.messages.getString("llmscan.options.title"));
        setLayout(new BorderLayout(8, 8));

        JPanel top = new JPanel(new GridBagLayout());
        top.add(
                new JLabel(Constant.messages.getString("llmscan.options.timeout.label")),
                LayoutHelper.getGBC(0, 0, 1, 0));
        top.add(timeoutSpinner, LayoutHelper.getGBC(1, 0, 1, 0));
        add(top, BorderLayout.NORTH);

        apisPanel.setLayout(new GridBagLayout());
        JScrollPane scroll = new JScrollPane(apisPanel);
        scroll.setBorder(
                BorderFactory.createTitledBorder(
                        Constant.messages.getString("llmscan.options.apis.title")));
        add(scroll, BorderLayout.CENTER);

        JButton addButton = new JButton(Constant.messages.getString("llmscan.options.apis.add"));
        addButton.addActionListener(e -> addRow(new LlmApiConfig()));
        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bottom.add(addButton);
        JLabel hint = new JLabel(Constant.messages.getString("llmscan.options.apis.hint"));
        bottom.add(hint);
        add(bottom, BorderLayout.SOUTH);
    }

    // Chức năng: Thêm dữ liệu được chỉ định vào cấu trúc đang quản lý.
    private void addRow(LlmApiConfig config) {
        ApiRow row = new ApiRow(config, rows.size() + 1);
        rows.add(row);
        rebuildApisPanel();
    }

    // Chức năng: Dựng lại panel danh sách cấu hình API LLM.
    private void rebuildApisPanel() {
        apisPanel.removeAll();
        int gridRow = 0;
        for (int i = 0; i < rows.size(); i++) {
            ApiRow row = rows.get(i);
            row.setIndex(i + 1);
            GridBagConstraints gbcTitle = LayoutHelper.getGBC(0, gridRow++, 3, 1.0);
            gbcTitle.insets = new Insets(8, 4, 2, 4);
            apisPanel.add(row.titleLabel, gbcTitle);

            apisPanel.add(
                    new JLabel(Constant.messages.getString("llmscan.options.endpoint.label")),
                    LayoutHelper.getGBC(0, gridRow, 1, 0));
            apisPanel.add(row.endpointField, LayoutHelper.getGBC(1, gridRow, 1, 1.0));
            apisPanel.add(row.removeButton, LayoutHelper.getGBC(2, gridRow++, 1, 0));

            apisPanel.add(
                    new JLabel(Constant.messages.getString("llmscan.options.model.label")),
                    LayoutHelper.getGBC(0, gridRow, 1, 0));
            apisPanel.add(row.modelField, LayoutHelper.getGBC(1, gridRow++, 1, 1.0));

            apisPanel.add(
                    new JLabel(Constant.messages.getString("llmscan.options.apikey.label")),
                    LayoutHelper.getGBC(0, gridRow, 1, 0));
            apisPanel.add(row.apiKeyField, LayoutHelper.getGBC(1, gridRow++, 1, 1.0));
        }
        apisPanel.revalidate();
        apisPanel.repaint();
    }

    // Chức năng: Nạp tham số đã lưu vào các trường trên panel cấu hình.
    @Override
    public void initParam(Object mainOptions) {
        LlmScanParam param = ((OptionsParam) mainOptions).getParamSet(LlmScanParam.class);
        timeoutSpinner.setValue(param.getTimeoutSeconds());
        rows.clear();
        List<LlmApiConfig> configs = param.getApiConfigs();
        if (configs.isEmpty()) {
            configs = List.of(new LlmApiConfig());
        }
        for (LlmApiConfig c : configs) {
            rows.add(new ApiRow(c, rows.size() + 1));
        }
        // Wire remove buttons (cần rows list cuối cùng).
        for (ApiRow row : rows) {
            row.wireRemove();
        }
        rebuildApisPanel();
    }

    // Chức năng: Kiểm tra dữ liệu hoặc bằng chứng theo quy tắc.
    @Override
    public void validateParam(Object mainOptions) {
        List<LlmApiConfig> configs = collectFromUi();
        long usable = configs.stream().filter(LlmApiConfig::isComplete).count();
        if (usable == 0) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("llmscan.options.error.noApi"));
        }
    }

    // Chức năng: Nạp hoặc lưu cấu hình, dữ liệu.
    @Override
    public void saveParam(Object mainOptions) {
        LlmScanParam param = ((OptionsParam) mainOptions).getParamSet(LlmScanParam.class);
        param.setApiConfigs(collectFromUi());
        param.setTimeoutSeconds((Integer) timeoutSpinner.getValue());
    }

    // Chức năng: Chuẩn bị hoặc xử lý dữ liệu cho bước sau.
    private List<LlmApiConfig> collectFromUi() {
        List<LlmApiConfig> configs = new ArrayList<>();
        for (ApiRow row : rows) {
            String endpoint = row.endpointField.getText().trim();
            String model = row.modelField.getText().trim();
            String key = new String(row.apiKeyField.getPassword()).trim();
            // Giữ lại row có bất kỳ dữ liệu nào; bỏ row hoàn toàn trống.
            if (endpoint.isEmpty() && model.isEmpty() && key.isEmpty()) {
                continue;
            }
            configs.add(new LlmApiConfig(endpoint, model, key));
        }
        return configs;
    }

    // Chức năng: Trả về giá trị HelpIndex.
    @Override
    public String getHelpIndex() {
        return "llmscan.options";
    }

    private final class ApiRow {
        final JLabel titleLabel = new JLabel();
        final JTextField endpointField = new JTextField(30);
        final JTextField modelField = new JTextField(20);
        final JPasswordField apiKeyField = new JPasswordField(20);
        final JButton removeButton =
                new JButton(Constant.messages.getString("llmscan.options.apis.remove"));

        ApiRow(LlmApiConfig config, int index) {
            setIndex(index);
            endpointField.setText(config.getEndpoint());
            modelField.setText(config.getModel());
            apiKeyField.setText(config.getApiKey());
            wireRemove();
        }

        // Chức năng: Cập nhật giá trị Index.
        void setIndex(int index) {
            titleLabel.setText(Constant.messages.getString("llmscan.options.apis.entry", index));
        }

        // Chức năng: Gắn hành động xóa cấu hình API vào nút tương ứng.
        void wireRemove() {
            // Gỡ listener cũ để tránh nhân đôi khi rebuild.
            for (var l : removeButton.getActionListeners()) {
                removeButton.removeActionListener(l);
            }
            removeButton.addActionListener(
                    e -> {
                        rows.remove(ApiRow.this);
                        if (rows.isEmpty()) {
                            rows.add(new ApiRow(new LlmApiConfig(), 1));
                            rows.get(0).wireRemove();
                        }
                        rebuildApisPanel();
                    });
        }
    }
}
