import javax.swing.*;
import javax.swing.text.*;
import java.awt.*;
import java.awt.event.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import java.util.regex.*;

/** Styled plain text. Remote messages are never interpreted as HTML. */
final class ChatLog extends JTextPane {
    private static final String TARGET = "link-target";
    private static final Pattern LINKS = Pattern.compile(
            "(?i)chat:\\?(?:key=)?(?:BiglyBT(?:: *|%3A(?:%20)*)[\\p{L}\\d_-]+(?:: *[\\p{L}\\d_-]+)+|[^\\s<>\\\"]+)|(?:https?://|magnet:\\?)[^\\s<>\\\"]+");
    private final Consumer<String> join;

    ChatLog(Consumer<String> join) {
        this.join = join;
        setEditable(false);
        setMargin(new Insets(12,12,12,12));
        setFont(UIManager.getFont("TextArea.font"));
        var mouse = new MouseAdapter() {
            public void mouseMoved(MouseEvent e) {
                setCursor(Cursor.getPredefinedCursor(target(e) == null ? Cursor.TEXT_CURSOR : Cursor.HAND_CURSOR));
            }
            public void mouseClicked(MouseEvent e) {
                String url = target(e);
                if (url != null && SwingUtilities.isLeftMouseButton(e) && getSelectedText() == null) activate(url);
            }
        };
        addMouseListener(mouse);
        addMouseMotionListener(mouse);
    }

    private String target(MouseEvent e) {
        int index = viewToModel2D(e.getPoint());
        if (index < 0 || index >= getDocument().getLength()) return null;
        try {
            var start = modelToView2D(index);
            var end = modelToView2D(index + 1);
            if (start == null || end == null || e.getY() >= start.getMaxY()
                    || e.getX() > Math.max(start.getX(), end.getX()) + 12) return null;
        } catch (BadLocationException ignored) { return null; }
        return linkAt(index);
    }

    String linkAt(int index) {
        return (String)getStyledDocument().getCharacterElement(index).getAttributes().getAttribute(TARGET);
    }

    static String channel(String url) {
        String key = url.substring(6).split("&",2)[0];
        if (key.regionMatches(true,0,"key=",0,4)) key = key.substring(4);
        String decoded = URLDecoder.decode(key, StandardCharsets.UTF_8);
        if (decoded.isBlank() || decoded.length() > 512 || decoded.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("频道名无效");
        return decoded;
    }

    void activate(String url) {
        try {
            if (url.regionMatches(true,0,"chat:?",0,6)) {
                join.accept(channel(url));
                return;
            }
            URI target = URI.create(url);
            if (!target.getScheme().matches("(?i)https?|magnet")) return;
            var prompt = new JTextArea("使用系统默认程序打开链接？\n" + url, 5, 48);
            prompt.setLineWrap(true);
            prompt.setEditable(false);
            if (JOptionPane.showConfirmDialog(this,new JScrollPane(prompt),"打开链接",
                    JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION) Desktop.getDesktop().browse(target);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "无法打开链接 · " + e.getMessage());
        }
    }

    void message(String header, String body) {
        var title = new SimpleAttributeSet();
        StyleConstants.setForeground(title,new Color(0x28605D));
        StyleConstants.setBold(title,true);
        append(header + "\n",title);
        var matches = LINKS.matcher(body);
        int last = 0;
        while (matches.find()) {
            String url = matches.group().replaceFirst("[.,;!?，。！？；]+$", "");
            append(body.substring(last,matches.start()),null);
            var style = new SimpleAttributeSet();
            StyleConstants.setForeground(style,new Color(0x075EC2));
            StyleConstants.setUnderline(style,true);
            style.addAttribute(TARGET,url);
            String label = url;
            if (url.regionMatches(true,0,"chat:?",0,6)) {
                try { label = "chat:?" + channel(url); } catch (IllegalArgumentException ignored) {}
            }
            append(label,style);
            last = matches.start()+url.length();
        }
        append(body.substring(last) + "\n\n",null);
    }

    private void append(String text, AttributeSet attributes) {
        try { getDocument().insertString(getDocument().getLength(), text, attributes); }
        catch (BadLocationException impossible) { throw new AssertionError(impossible); }
    }

    @Override public boolean getScrollableTracksViewportWidth() { return true; }
}
