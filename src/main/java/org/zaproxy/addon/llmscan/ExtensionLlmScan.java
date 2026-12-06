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

    public ExtensionLlmScan() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void init() {
        super.init();
        param = new LlmScanParam();
    }

    public LlmScanParam getParam() {
        return param;
    }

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

    private ZapMenuItem getMenuImport() {
        if (menuImport == null) {
            menuImport = new ZapMenuItem(PREFIX + ".topmenu.import.importllm");
            menuImport.addActionListener(e -> getImportDialog().setVisible(true));
        }
        return menuImport;
    }

    private ImportOpenApiWithLlmDialog getImportDialog() {
        if (importDialog == null) {
            importDialog = new ImportOpenApiWithLlmDialog(param);
        }
        return importDialog;
    }

    @Override
    public String getAuthor() {
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
<<<<<<< HEAD
        return "Duc Van";
=======
        return "Your Name / Your Org";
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
    public String getDescription() {
        return Constant.messages.getString("llmscan.desc");
    }

    @Override
    public boolean canUnload() {
        return true;
    }
}
