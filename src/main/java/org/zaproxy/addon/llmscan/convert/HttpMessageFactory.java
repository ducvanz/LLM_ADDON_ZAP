package org.zaproxy.addon.llmscan.convert;

import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.llmscan.parser.model.HttpRequestSpec;
import org.zaproxy.zap.network.HttpRequestBody;

public final class HttpMessageFactory {

    private HttpMessageFactory() {}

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
