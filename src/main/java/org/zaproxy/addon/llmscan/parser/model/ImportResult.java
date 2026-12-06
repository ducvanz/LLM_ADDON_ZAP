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

/** Aggregate result of parsing one LLM response: what was accepted and what was rejected. */
public final class ImportResult {

    private final List<RequestSequence> sequences = new ArrayList<>();
    private final List<String> rejected = new ArrayList<>();
    private String rawResponse;

    public List<RequestSequence> getSequences() {
        return sequences;
    }

    /** Human-readable reasons for every item that failed validation and was skipped. */
    public List<String> getRejected() {
        return rejected;
    }

    public String getRawResponse() {
        return rawResponse;
    }

    public void setRawResponse(String rawResponse) {
        this.rawResponse = rawResponse;
    }

    public int totalRequestCount() {
        return sequences.stream().mapToInt(s -> s.getRequests().size()).sum();
    }
}
