package com.aegis.gateway.telemetry;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

public record SecurityEventPageResponse(
    List<SecurityEventResponse> content,
    int page,
    int size,
    long totalElements,
    int totalPages,
    boolean hasNext,
    boolean hasPrevious
) {
    @JsonProperty("events")
    public List<SecurityEventResponse> events() {
        return content;
    }
}
