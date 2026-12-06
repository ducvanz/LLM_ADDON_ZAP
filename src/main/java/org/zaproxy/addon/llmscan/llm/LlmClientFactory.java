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

<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
<<<<<<< HEAD
import java.util.List;

=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
/**
 * Single place to add support for a genuinely different wire protocol (e.g. the native Anthropic
 * Messages API) without touching any other class in this add-on. Every consumer only ever holds an
 * {@link LlmClient} reference.
 */
public final class LlmClientFactory {

    private LlmClientFactory() {}

    public static LlmClient create() {
        return new OpenAiCompatibleClient();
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
