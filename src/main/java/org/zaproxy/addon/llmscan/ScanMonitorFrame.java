package org.zaproxy.addon.llmscan;

import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import org.parosproxy.paros.Constant;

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
    private Runnable stopAction;

    // Chức năng: Khởi tạo lớp và thiết lập trạng thái ban đầu cho đối tượng.
    public ScanMonitorFrame(String title) {
        SwingUtilities.invokeLater(() -> createFrame(title));
    }

    // Chức năng: Cập nhật nội dung cache đang hiển thị trên monitor.
    public void updateCache(String sequenceName, Map<String, String> entries) {
        synchronized (this) {
            caches.put(sequenceName, new LinkedHashMap<>(entries));
        }
        refresh();
    }

    // Chức năng: Tạo chỉ dẫn để cập nhật memo qua các round.
    public void updateMemo(String updatedMemo) {
        synchronized (this) {
            memo = updatedMemo == null || updatedMemo.isBlank() ? "(empty)" : updatedMemo;
        }
        refresh();
    }

    // Chức năng: Đánh dấu tác vụ scan đã hoàn tất.
    public void markComplete() {
        SwingUtilities.invokeLater(
                () -> {
                    if (frame != null && !closed) frame.setTitle("LLM Scan Monitor — Complete");
                });
    }

    // Chức năng: Cập nhật giá trị StopAction.
    public void setStopAction(Runnable action) {
        synchronized (this) {
            stopAction = action;
        }
        SwingUtilities.invokeLater(this::addStopButton);
    }

    // Chức năng: Thêm dữ liệu được chỉ định vào cấu trúc đang quản lý.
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

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    private void createFrame(String title) {
        if (GraphicsEnvironment.isHeadless()) return;
        frame = new JFrame(title);
        frame.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        frame.addWindowListener(
                new WindowAdapter() {
                    // Chức năng: Xử lý sự kiện đóng cửa sổ monitor.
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

    // Chức năng: Tạo đối tượng hoặc dữ liệu cho bước tiếp theo.
    private static JTextArea createTextArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        return area;
    }

    // Chức năng: Làm mới nội dung giao diện từ trạng thái hiện tại.
    private void refresh() {
        SwingUtilities.invokeLater(this::render);
    }

    // Chức năng: Dựng phần hiển thị của monitor.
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

    // Chức năng: Kiểm tra trạng thái SensitiveKey.
    private static boolean isSensitiveKey(String key) {
        return key != null
                && key.matches(
                        "(?i).*token.*|.*password.*|.*secret.*|.*authorization.*|.*cookie.*|.*api[_-]?key.*");
    }

    // Chức năng: Che thông tin nhạy cảm trong memo trước khi hiển thị.
    private static String redactMemo(String text) {
        String redacted = JWT.matcher(text).replaceAll("[REDACTED JWT]");
        redacted = BEARER_TOKEN.matcher(redacted).replaceAll("$1[REDACTED]");
        return NAMED_SECRET.matcher(redacted).replaceAll("$1[REDACTED]");
    }
}
