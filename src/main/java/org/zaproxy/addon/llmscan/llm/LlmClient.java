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
package org.zaproxy.addon.llmscan.llm;

/**
 * Minimal, provider-agnostic contract for talking to an LLM.
 *
 * <p>Implementations must only throw {@link LlmException} for transport/auth/protocol failures. A
 * "weird" or refusal-style answer from the model is still a successful call from this interface's
 * point of view - it is the caller's job (the parser) to decide whether the text received is
 * usable.
 */
public interface LlmClient {

    // Chức năng: Gửi yêu cầu tới LLM và trả về nội dung phản hồi dạng văn bản.
    String complete(LlmRequest request) throws LlmException;
}
