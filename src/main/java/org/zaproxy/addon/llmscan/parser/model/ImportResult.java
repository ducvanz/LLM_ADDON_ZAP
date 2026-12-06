package org.zaproxy.addon.llmscan.parser.model;

import java.util.ArrayList;
import java.util.List;

/** Aggregate result of parsing one LLM response: what was accepted and what was rejected. */
public final class ImportResult {

    private final List<RequestSequence> sequences = new ArrayList<>();
    private final List<String> rejected = new ArrayList<>();
    private String rawResponse;

    // Chức năng: Trả về giá trị Sequences.
    public List<RequestSequence> getSequences() {
        return sequences;
    }

    // Chức năng: Trả về giá trị Rejected.
    /** Human-readable reasons for every item that failed validation and was skipped. */
    public List<String> getRejected() {
        return rejected;
    }

    // Chức năng: Trả về giá trị RawResponse.
    public String getRawResponse() {
        return rawResponse;
    }

    // Chức năng: Cập nhật giá trị RawResponse.
    public void setRawResponse(String rawResponse) {
        this.rawResponse = rawResponse;
    }

    // Chức năng: Đếm tổng số request trong kết quả import.
    public int totalRequestCount() {
        return sequences.stream().mapToInt(s -> s.getRequests().size()).sum();
    }
}
