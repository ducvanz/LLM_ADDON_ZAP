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
package org.zaproxy.addon.llmscan.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Iterator;
import java.util.Locale;

/**
 * Finds the dot-path of the authentication token inside a sample login response, so the real login
 * response can be read at the same place. Pure logic with no ZAP dependency.
 */
public final class TokenLocator {

    /** Fallback alternatives when the sample does not reveal a clear token field. */
    public static final String DEFAULT_PATHS =
            "token|auth_token|authToken|access_token|accessToken|jwt|id_token|data.token";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private TokenLocator() {}

    // Chức năng: Tìm dữ liệu hoặc bằng chứng thỏa điều kiện.
    /**
     * Returns the dot-path (e.g. {@code data.token}) of the most likely token field in the sample
     * JSON, or {@link #DEFAULT_PATHS} when the sample is empty or no candidate is found.
     */
    public static String locate(String sampleJson) {
        if (sampleJson == null || sampleJson.isBlank()) {
            return DEFAULT_PATHS;
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(sampleJson);
        } catch (Exception e) {
            return DEFAULT_PATHS;
        }
        String byName = search(root, "", true);
        if (byName != null) {
            return byName;
        }
        String byShape = search(root, "", false);
        return byShape != null ? byShape : DEFAULT_PATHS;
    }

    // Chức năng: Xử lý bước search trong lớp TokenLocator.
    /**
     * Depth-first search for a token. When {@code byName} is true, matches fields whose name looks
     * like a token holder; otherwise matches string values that look like a JWT or long opaque
     * token.
     */
    private static String search(JsonNode node, String path, boolean byName) {
        if (node == null) {
            return null;
        }
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                JsonNode child = node.get(name);
                String childPath = path.isEmpty() ? name : path + "." + name;
                if (byName
                        && child.isValueNode()
                        && isTokenName(name)
                        && !child.asText().isBlank()) {
                    return childPath;
                }
                if (!byName && child.isValueNode() && looksLikeToken(child.asText())) {
                    return childPath;
                }
                String nested = search(child, childPath, byName);
                if (nested != null) {
                    return nested;
                }
            }
        }
        // Arrays are not a usual place for a login token; skipped on purpose.
        return null;
    }

    // Chức năng: Kiểm tra trạng thái TokenName.
    private static boolean isTokenName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.equals("token")
                || lower.equals("jwt")
                || lower.endsWith("access_token")
                || lower.endsWith("accesstoken")
                || lower.endsWith("auth_token")
                || lower.endsWith("authtoken")
                || lower.endsWith("id_token")
                || lower.endsWith("idtoken")
                || lower.endsWith("accessjwt");
    }

    // Chức năng: Xử lý bước looksLikeToken trong lớp TokenLocator.
    private static boolean looksLikeToken(String value) {
        if (value == null) {
            return false;
        }
        if (value.startsWith("eyJ") && value.chars().filter(c -> c == '.').count() >= 2) {
            return true; // JWT
        }
        return value.length() >= 24 && value.matches("[A-Za-z0-9._~+/=-]+");
    }
}
