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
package org.zaproxy.addon.llmscan.llm;

import java.util.List;

/**
 * Single place to add support for a genuinely different wire protocol (e.g. the native Anthropic
 * Messages API) without touching any other class in this add-on. Every consumer only ever holds an
 * {@link LlmClient} reference.
 */
public final class LlmClientFactory {

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private LlmClientFactory() {}

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    public static LlmClient create() {
        return new OpenAiCompatibleClient();
    }

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    /**
     * Tạo client xoay vòng qua N API configs (version mới). Nếu danh sách rỗng/null thì fallback về
     * single client.
     */
    public static LlmClient createRotating(List<LlmApiConfig> configs) {
        if (configs == null) {
            return create();
        }
        List<LlmApiConfig> usable =
                configs.stream().filter(c -> c != null && c.isComplete()).toList();
        if (usable.isEmpty()) {
            return create();
        }
        if (usable.size() == 1) {
            // Vẫn bọc 1 entry để log nhất quán, nhưng bản chất chỉ 1 API.
            return new RotatingLlmClient(usable);
        }
        return new RotatingLlmClient(usable);
    }
}
