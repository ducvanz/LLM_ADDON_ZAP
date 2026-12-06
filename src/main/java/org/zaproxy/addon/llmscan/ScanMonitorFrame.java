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
package org.zaproxy.addon.llmscan;

import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
<<<<<<< HEAD
import javax.swing.JButton;
import javax.swing.JFrame;
=======
<<<<<<< HEAD
import javax.swing.JButton;
import javax.swing.JFrame;
=======
<<<<<<< HEAD
import javax.swing.JButton;
import javax.swing.JFrame;
=======
<<<<<<< HEAD
import javax.swing.JButton;
import javax.swing.JFrame;
=======
import javax.swing.JFrame;
<<<<<<< HEAD
import javax.swing.JButton;
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
<<<<<<< HEAD
import org.parosproxy.paros.Constant;
=======
<<<<<<< HEAD
import org.parosproxy.paros.Constant;
=======
<<<<<<< HEAD
import org.parosproxy.paros.Constant;
=======
<<<<<<< HEAD
import org.parosproxy.paros.Constant;
=======
<<<<<<< HEAD
import org.parosproxy.paros.Constant;
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

/** Modeless live view of the per-sequence request caches and the shared inter-round memo. */
public final class ScanMonitorFrame {

    private static final Pattern JWT =
            Pattern.compile("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\b");
    private static final Pattern BEARER_TOKEN =
            Pattern.compile("(?i)(Bearer\\s+)[A-Za-z0-9._~+/-]+=*");
    private static final Pattern NAMED_SECRET =
            Pattern.compile(
                    "(?i)(\\b(?:auth|access|refresh)?[_-]?(?:token|password|secret|api[_-]?key|authorization)\\b\\s*[=:]\\s*)(?:\\\"[^\\\"]*\\\"|[^\\s,;]+)");

    private final Map<String, Map<String, String>> caches = new LinkedHashMap<>();
    private String memo = "Waiting for Round 1 observations...";
    private JFrame frame;
    private JTextArea cacheArea;
    private JTextArea memoArea;
    private boolean closed;
<<<<<<< HEAD
    private Runnable stopAction;
=======
<<<<<<< HEAD
    private Runnable stopAction;
=======
<<<<<<< HEAD
    private Runnable stopAction;
=======
<<<<<<< HEAD
    private Runnable stopAction;
=======
<<<<<<< HEAD
    private Runnable stopAction;
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6

    public ScanMonitorFrame(String title) {
        SwingUtilities.invokeLater(() -> createFrame(title));
    }

    public void updateCache(String sequenceName, Map<String, String> entries) {
        synchronized (this) {
            caches.put(sequenceName, new LinkedHashMap<>(entries));
        }
        refresh();
    }

    public void updateMemo(String updatedMemo) {
        synchronized (this) {
            memo = updatedMemo == null || updatedMemo.isBlank() ? "(empty)" : updatedMemo;
        }
        refresh();
    }

    public void markComplete() {
        SwingUtilities.invokeLater(
                () -> {
                    if (frame != null && !closed) frame.setTitle("LLM Scan Monitor — Complete");
                });
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    public void setStopAction(Runnable action) {
        synchronized (this) {
            stopAction = action;
        }
        SwingUtilities.invokeLater(this::addStopButton);
    }

    private void addStopButton() {
        if (frame == null || closed || stopAction == null) return;
        JButton stop = new JButton(Constant.messages.getString("llmscan.monitor.stop"));
        stop.addActionListener(
                event -> {
                    stop.setEnabled(false);
                    stop.setText(Constant.messages.getString("llmscan.monitor.stopping"));
                    Runnable action;
                    synchronized (ScanMonitorFrame.this) {
                        action = stopAction;
                    }
                    if (action != null) action.run();
                });
        frame.add(stop, java.awt.BorderLayout.SOUTH);
        frame.revalidate();
    }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
    private void createFrame(String title) {
        if (GraphicsEnvironment.isHeadless()) return;
        frame = new JFrame(title);
        frame.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        frame.addWindowListener(
                new WindowAdapter() {
                    @Override
                    public void windowClosed(WindowEvent event) {
                        synchronized (ScanMonitorFrame.this) {
                            closed = true;
                        }
                    }
                });

        cacheArea = createTextArea();
        memoArea = createTextArea();
        JScrollPane cacheScroll = new JScrollPane(cacheArea);
        cacheScroll.setBorder(BorderFactory.createTitledBorder("Request cache by sequence"));
        JScrollPane memoScroll = new JScrollPane(memoArea);
        memoScroll.setBorder(
                BorderFactory.createTitledBorder("Saved memo and Round 1 observations"));

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, cacheScroll, memoScroll);
        split.setResizeWeight(0.42);
        frame.setContentPane(split);
        frame.setSize(1100, 650);
        frame.setLocationByPlatform(true);
        frame.setVisible(true);
        render();
    }

    private static JTextArea createTextArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        return area;
    }

    private void refresh() {
        SwingUtilities.invokeLater(this::render);
    }

    private void render() {
        if (closed || cacheArea == null || memoArea == null) return;
        StringBuilder cacheText = new StringBuilder();
        synchronized (this) {
            if (caches.isEmpty()) {
                cacheText.append("No cache entries yet.\n");
            } else {
                for (Map.Entry<String, Map<String, String>> sequence : caches.entrySet()) {
                    cacheText.append("Sequence: ").append(sequence.getKey()).append('\n');
                    if (sequence.getValue().isEmpty()) {
                        cacheText.append("  (empty)\n");
                    } else {
                        sequence.getValue()
                                .forEach(
                                        (key, value) ->
                                                cacheText
                                                        .append("  ")
                                                        .append(key)
                                                        .append(" = ")
                                                        .append(
                                                                isSensitiveKey(key)
                                                                        ? "[REDACTED]"
                                                                        : value)
                                                        .append('\n'));
                    }
                    cacheText.append('\n');
                }
            }
            memoArea.setText(redactMemo(memo));
        }
        cacheArea.setText(cacheText.toString());
        cacheArea.setCaretPosition(cacheArea.getDocument().getLength());
        memoArea.setCaretPosition(0);
    }

    private static boolean isSensitiveKey(String key) {
        return key != null
                && key.matches(
                        "(?i).*token.*|.*password.*|.*secret.*|.*authorization.*|.*cookie.*|.*api[_-]?key.*");
    }

    private static String redactMemo(String text) {
        String redacted = JWT.matcher(text).replaceAll("[REDACTED JWT]");
        redacted = BEARER_TOKEN.matcher(redacted).replaceAll("$1[REDACTED]");
        return NAMED_SECRET.matcher(redacted).replaceAll("$1[REDACTED]");
    }
}
