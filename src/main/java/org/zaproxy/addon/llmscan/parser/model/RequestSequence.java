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

import java.util.ArrayList;
import java.util.List;

/**
 * A named, ordered group of HTTP requests - corresponds to one "scenario"/"flow" the LLM identified
 * in the OpenAPI spec (e.g. create -> read -> update -> delete of the same resource). A standalone
 * endpoint with no dependencies becomes a sequence of length one.
 */
public final class RequestSequence {

    private String name;
    private List<HttpRequestSpec> requests = new ArrayList<>();

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public List<HttpRequestSpec> getRequests() {
        return requests;
    }

    public void setRequests(List<HttpRequestSpec> requests) {
        this.requests = requests == null ? new ArrayList<>() : requests;
    }
}
