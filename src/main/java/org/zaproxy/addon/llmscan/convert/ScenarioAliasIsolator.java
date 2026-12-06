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
package org.zaproxy.addon.llmscan.convert;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.addon.llmscan.parser.model.RequestSequence;

/**
 * Gives the credentials a scenario extracts for its own users an alias of their own.
 *
 * <p>Every scenario starts with the shared, pre-authenticated session ({@code auth_token}). When a
 * scenario registers or logs in a different user and stores that user's token under the same alias
 * (the LLM often does, despite the prompt), later requests cannot tell the two tokens apart. Here
 * such an alias is renamed, e.g. {@code auth_token} becomes {@code auth_token_423687}, in the step
 * that extracts it and in every later step; earlier uses keep meaning the shared session.
 *
 * <p>Pure logic, no ZAP dependency.
 */
public final class ScenarioAliasIsolator {

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private ScenarioAliasIsolator() {}

    /**
     * Renames, in place, every alias in {@code sharedAliases} that a step of the sequence extracts.
     *
     * @param sequence the scenario to rewrite
     * @param sharedAliases aliases already present in the scenario's cache (the shared session)
     * @param suffix unique suffix for the new alias names, e.g. the scan's run id
     * @return old alias to new alias, empty when nothing was renamed
     */
    public static Map<String, String> isolate(
            RequestSequence sequence, Set<String> sharedAliases, String suffix) {
        Map<String, String> renamed = new LinkedHashMap<>();
        if (sequence == null || sharedAliases == null || sharedAliases.isEmpty()) {
            return renamed;
        }
        List<HttpRequestSpec> requests = sequence.getRequests();
        for (HttpRequestSpec spec : requests) {
            renamed.forEach((from, to) -> replacePlaceholder(spec, from, to));
            Map<String, String> extract = new LinkedHashMap<>();
            spec.getExtract()
                    .forEach(
                            (alias, path) -> {
                                if (sharedAliases.contains(alias)) {
                                    String isolated =
                                            renamed.computeIfAbsent(alias, a -> a + "_" + suffix);
                                    extract.put(isolated, path);
                                } else {
                                    extract.put(alias, path);
                                }
                            });
            spec.setExtract(extract);
        }
        return renamed;
    }

    // Chức năng: Xử lý bước replacePlaceholder trong lớp ScenarioAliasIsolator.
    private static void replacePlaceholder(HttpRequestSpec spec, String from, String to) {
        String token = "{{" + from + "}}";
        String replacement = "{{" + to + "}}";
        spec.setUrl(replace(spec.getUrl(), token, replacement));
        spec.setBody(replace(spec.getBody(), token, replacement));
        spec.setMatching(replace(spec.getMatching(), token, replacement));
        Map<String, String> headers = new LinkedHashMap<>();
        spec.getHeaders().forEach((k, v) -> headers.put(k, replace(v, token, replacement)));
        spec.setHeaders(headers);
    }

    // Chức năng: Xử lý bước replace trong lớp ScenarioAliasIsolator.
    private static String replace(String text, String token, String replacement) {
        return text == null ? null : text.replace(token, replacement);
    }
}
