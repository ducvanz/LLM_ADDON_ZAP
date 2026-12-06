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

import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.zap.network.HttpRequestBody;

/**
 * Converts the LLM-derived, provider-agnostic {@link HttpRequestSpec} into a ZAP {@link
 * HttpMessage} exactly as specified, without any automatic modification or addition of headers. The
 * request is forwarded verbatim from the LLM output - no tokens, authorization, or other headers
 * are injected.
 *
 * <p>NOTE: {@code HttpRequestHeader} / {@code HttpRequestBody} constructor signatures can differ
 * slightly between ZAP core versions. This is the one place in the add-on where that matters -
 * verify against the ZAP core jar you are building against and adjust here only.
 */
public final class HttpMessageFactory {

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    private HttpMessageFactory() {}

    // Chức năng: Chuyển HttpRequestSpec thành HttpMessage để ZAP gửi request.
    public static HttpMessage toHttpMessage(HttpRequestSpec spec)
            throws HttpMalformedHeaderException {
        if (!spec.isValid()) {
            throw new IllegalArgumentException("Invalid request spec: " + spec);
        }

        HttpMessage msg = new HttpMessage();
        String body = spec.getBody() == null ? "" : spec.getBody();

        StringBuilder headerString = new StringBuilder();
        headerString
                .append(spec.getMethod())
                .append(' ')
                .append(spec.getUrl())
                .append(" HTTP/1.1\r\n");

        for (var e : spec.getHeaders().entrySet()) {
            headerString.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
        }
        headerString.append("\r\n");

        HttpRequestHeader reqHeader = new HttpRequestHeader(headerString.toString());
        msg.setRequestHeader(reqHeader);
        msg.setRequestBody(new HttpRequestBody(body));
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());

        return msg;
    }
}
