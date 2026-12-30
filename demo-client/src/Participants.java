import com.biglybt.sdk.*;
import javax.swing.*;
import javax.swing.table.*;
import java.util.*;
import java.util.prefs.Preferences;

final class Participants extends AbstractTableModel {
    private static class Member {
        final String key;
        String name;
        int count;
        boolean friendKey;
        Member(String key) { this.key = key; }
    }
    private final List<Member> rows = new ArrayList<>();
    private final Preferences favorites = Preferences.userNodeForPackage(Participants.class).node("biglybt-demo/favorites");
    final JTable table = new JTable(this) {
        public String getToolTipText(java.awt.event.MouseEvent e) {
            int row = rowAtPoint(e.getPoint());
            if (row < 0) return null;
            var member = rows.get(convertRowIndexToModel(row));
            return member.key.substring(0,12) + (member.friendKey ? " · 已广播好友公钥" : "") + " · 星标仅保存在本机";
        }
    };

    Participants() {
        table.setRowHeight(25);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(145);
        table.setShowGrid(false);
        table.setFillsViewportHeight(true);
        var renderer = new DefaultTableCellRenderer();
        renderer.putClientProperty("html.disable", Boolean.TRUE);
        table.getColumnModel().getColumn(0).setCellRenderer(renderer);
    }

    void update(List<MsgSyncChatClient.ChatMessage> history) {
        Map<String,Member> authors = new LinkedHashMap<>();
        for (var m : history) {
            try {
                byte[] pk = m.publicKey49();
                if (pk == null || pk.length != 49 || m.controlDict() != null) continue;
                String key = Base64.getUrlEncoder().withoutPadding().encodeToString(pk);
                var payload = m.decodePayload();
                if (payload == null) continue;
                var row = authors.computeIfAbsent(key,Member::new);
                row.name = m.getDisplayName();
                row.count++;
                byte[] friend = Bencode.asBytes(payload.get("f_pk"));
                row.friendKey |= friend != null && friend.length > 0;
            } catch (RuntimeException ignored) { /* Unsupported application payload. */ }
        }
        rows.clear();
        rows.addAll(authors.values());
        rows.sort(Comparator.comparing(m -> m.name,String.CASE_INSENSITIVE_ORDER));
        fireTableDataChanged();
    }

    public int getRowCount() { return rows.size(); }
    public int getColumnCount() { return 4; }
    public String getColumnName(int i) { return new String[]{"名称","消息","好友键","星标"}[i]; }
    public Class<?> getColumnClass(int i) { return i==3 ? Boolean.class : i==1 ? Integer.class : String.class; }
    public boolean isCellEditable(int row,int column) { return column == 3; }
    public Object getValueAt(int row,int column) {
        var m = rows.get(row);
        return switch(column) {
            case 0 -> m.name;
            case 1 -> m.count;
            case 2 -> m.friendKey ? "+" : "";
            default -> favorites.getBoolean(m.key,false);
        };
    }
    public void setValueAt(Object value,int row,int column) {
        if (column != 3) return;
        String key = rows.get(row).key;
        if (Boolean.TRUE.equals(value)) favorites.putBoolean(key,true);
        else favorites.remove(key);
        fireTableCellUpdated(row,column);
    }
}
