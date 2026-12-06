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

    // Chức năng: Trả về giá trị Name.
    public String getName() {
        return name;
    }

    // Chức năng: Cập nhật giá trị Name.
    public void setName(String name) {
        this.name = name;
    }

    // Chức năng: Trả về giá trị Requests.
    public List<HttpRequestSpec> getRequests() {
        return requests;
    }

    // Chức năng: Cập nhật giá trị Requests.
    public void setRequests(List<HttpRequestSpec> requests) {
        this.requests = requests == null ? new ArrayList<>() : requests;
    }
}
