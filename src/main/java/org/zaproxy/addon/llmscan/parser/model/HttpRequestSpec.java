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
package org.zaproxy.addon.llmscan.parser.model;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Plain data holder for a single HTTP request as described by the LLM's JSON output.
 *
 * <p>Intentionally free of any ZAP dependency so it can be unit tested and reused without pulling
 * in the whole ZAP core / UI classpath.
 */
public final class HttpRequestSpec {

    private String method = "GET";
    private String url;
    private Map<String, String> headers = new LinkedHashMap<>();
    private String body;
    private String note;

    public String getMethod() {
        return method;
    }

    public void setMethod(String method) {
        this.method = method == null ? "GET" : method.toUpperCase();
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public Map<String, String> getHeaders() {
        return headers;
    }

    public void setHeaders(Map<String, String> headers) {
        this.headers = headers == null ? new LinkedHashMap<>() : headers;
    }

    public String getBody() {
        return body;
    }

    public void setBody(String body) {
        this.body = body;
    }

    public String getNote() {
        return note;
    }

    public void setNote(String note) {
        this.note = note;
    }

    /**
     * Basic sanity check performed before this spec is trusted / converted into a ZAP HttpMessage.
     * The LLM output is never trusted blindly - every request must pass this before it is allowed
     * anywhere near ZAP's History / Sites Tree.
     */
    public boolean isValid() {
        if (url == null || url.isBlank()) {
            return false;
        }
        if (method == null
                || !method.matches("GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT")) {
            return false;
        }
        try {
            URI uri = URI.create(url);
            return uri.getScheme() != null
                    && (uri.getScheme().equals("http") || uri.getScheme().equals("https"))
                    && uri.getHost() != null
                    && !uri.getHost().isBlank();
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String toString() {
        return method + " " + url;
    }
}
