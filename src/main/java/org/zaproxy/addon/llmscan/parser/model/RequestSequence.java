package org.zaproxy.addon.llmscan.parser.model;

import java.util.ArrayList;
import java.util.List;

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
