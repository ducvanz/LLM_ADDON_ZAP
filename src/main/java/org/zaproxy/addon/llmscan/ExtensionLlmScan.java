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

import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.llmscan.api.LlmScanApi;
import org.zaproxy.zap.view.ZapMenuItem;

/**
 * Entry point of this add-on. Fully self-contained: the only external add-on dependency declared in
 * {@code llmscan.gradle.kts} is "commonlib" - it does NOT depend on, share code with, or call into
 * the official ZAP "llm" add-on in any way.
 */
public class ExtensionLlmScan extends ExtensionAdaptor {

    public static final String NAME = "ExtensionLlmScan";
    protected static final String PREFIX = "llmscan";

    private LlmScanParam param;
    private ZapMenuItem menuImport;
    private ImportOpenApiWithLlmDialog importDialog;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public ExtensionLlmScan() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    // Chức năng: Khởi tạo giao diện và thành phần tích hợp của addon.
    @Override
    public void init() {
        super.init();
        param = new LlmScanParam();
    }

    // Chức năng: Trả về giá trị Param.
    public LlmScanParam getParam() {
        return param;
    }

    // Chức năng: Đăng ký menu, API và thành phần giao diện vào ZAP.
    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        extensionHook.addOptionsParamSet(param);
        extensionHook.addApiImplementor(new LlmScanApi(this));

        if (hasView()) {
            extensionHook.getHookMenu().addImportMenuItem(getMenuImport());
            extensionHook.getHookView().addOptionPanel(new OptionsLlmScanPanel());
        }
    }

    // Chức năng: Trả về giá trị MenuImport.
    private ZapMenuItem getMenuImport() {
        if (menuImport == null) {
            menuImport = new ZapMenuItem(PREFIX + ".topmenu.import.importllm");
            menuImport.addActionListener(e -> getImportDialog().setVisible(true));
        }
        return menuImport;
    }

    // Chức năng: Trả về giá trị ImportDialog.
    private ImportOpenApiWithLlmDialog getImportDialog() {
        if (importDialog == null) {
            importDialog = new ImportOpenApiWithLlmDialog(param);
        }
        return importDialog;
    }

    // Chức năng: Trả về giá trị Author.
    @Override
    public String getAuthor() {
        return "Duc Van";
    }

    // Chức năng: Trả về giá trị Description.
    @Override
    public String getDescription() {
        return Constant.messages.getString("llmscan.desc");
    }

    // Chức năng: Kiểm tra khả năng Unload.
    @Override
    public boolean canUnload() {
        return true;
    }
}
