import com.biglybt.sdk.*;
import javax.swing.*;
import java.awt.*;
import java.net.*;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;

import static java.util.concurrent.TimeUnit.SECONDS;
import static javax.swing.SwingUtilities.invokeLater;

public final class ChatApp {
    static final DateTimeFormatter MESSAGE_TIME = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    static final String TEST_CHANNEL = "示例客户端测试频道";
    static final String COMMUNITY = "BiglyBT: General: Help";
    final JFrame frame = new JFrame("BiglyBT 社区 · SDK Chat");
    final JTextField seed = new JTextField(System.getProperty("seed", "dht.biglybt.com:6881"), 20);
    final JTextField hash = new JTextField(33), name = new JTextField(19);
    final JTextField nick = new JTextField("访客", 8), input = new JTextField();
    final JTextArea reviews = area();
    final ChatLog log = new ChatLog(key -> connect(false,false,false,key));
    final Participants members = new Participants();
    final JTabbedPane sidebar = new JTabbedPane();
    final JLabel network = new JLabel(" ");
    final JCheckBox ipv6 = new JCheckBox("IPv6",true);
    final JScrollPane chatScroll = new JScrollPane(log);
    final JComboBox<String> order = new JComboBox<>(new String[]{"会话顺序", "按时间"});
    final JLabel status = new JLabel("未连接"), room = new JLabel("选择社区或公开种子");
    final JLabel rating = new JLabel("种子评分  /  5");
    final JButton community = button("BiglyBT 社区", () -> connect(false,false));
    final JButton testChannel = button(TEST_CHANNEL, () -> connect(false,false,false,TEST_CHANNEL));
    final JButton send = button("发送", this::send);
    Session active;

    static JTextArea area() {
        var a = new JTextArea();
        a.setEditable(false);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setMargin(new Insets(12,12,12,12));
        return a;
    }

    static JButton button(String title, Runnable action) {
        var b = new JButton(title);
        b.addActionListener(e -> action.run());
        return b;
    }

    static JPanel row(Object... items) {
        var panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        for (Object item : items) panel.add(item instanceof Component c ? c : new JLabel(item.toString()));
        return panel;
    }

    static JPanel panel(Component top, Component center, Component bottom) {
        var p = new JPanel(new BorderLayout(8,8));
        if (top != null) p.add(top, BorderLayout.NORTH);
        p.add(center);
        if (bottom != null) p.add(bottom, BorderLayout.SOUTH);
        return p;
    }

    void show() {
        showWindow();
        testChannel.doClick(0);
    }

    void showWindow() {
        room.putClientProperty("html.disable",Boolean.TRUE);
        room.setToolTipText(null);
        var controls = new JPanel(new GridLayout(0,1));
        controls.add(row("引导节点", seed, community,
                testChannel,
                button("断开", this::stop), "昵称", nick, ipv6));
        controls.add(row("Infohash", hash, button("查询评分", () -> connect(true,false)),
                button("仅凭哈希加入（查询 iTorrents）", () -> connect(true,true))));
        controls.add(row("种子原名", name, button("按原名加入并查分", () -> connect(true,false,true)),
                "仅限公开种子 · 在线查询会把哈希发给 itorrents.org"));
        room.setFont(room.getFont().deriveFont(Font.BOLD, 17f));
        room.setPreferredSize(new Dimension(360,32));
        rating.setForeground(new Color(0x00756A));
        rating.setPreferredSize(new Dimension(220,32));
        var composer = panel(null, input, null);
        var heading = panel(null, room, null);
        heading.add(order, BorderLayout.EAST);
        order.setSelectedItem("按时间");
        order.setToolTipText("会话顺序优先保留消息前后关系，按时间则严格按估算发送时间升序排列");
        order.addActionListener(e -> {
            if (active != null && active.chat != null) active.render();
        });
        var chat = panel(heading, chatScroll, composer);
        composer.add(send, BorderLayout.EAST);
        ipv6.setToolTipText("下次连接默认引导节点时同时启用独立 IPv6 DHT，使用系统分配的 UDP 端口");
        sidebar.addTab("参与者 (0)", new JScrollPane(members.table));
        sidebar.addTab("种子评分", panel(rating,new JScrollPane(reviews),null));
        var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, chat, sidebar);
        split.setResizeWeight(.72);
        split.setDividerLocation(640);
        var root = panel(controls, split, panel(network,status,null));
        root.setBorder(BorderFactory.createEmptyBorder(12,16,12,16));
        frame.setContentPane(root);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setMinimumSize(new Dimension(Math.max(930, controls.getPreferredSize().width+60),560));
        frame.setSize(1000,680);
        frame.setLocationRelativeTo(null);
        input.addActionListener(e -> send());
        stop();
        frame.setVisible(!Boolean.getBoolean("demo.hidden"));
    }

    void stop() {
        if (active != null) active.close();
        active = null;
        send.setEnabled(false);
        input.setEnabled(false);
        network.setText(" ");
        status.setText("已断开");
    }

    void connect(boolean torrent, boolean lookup) {
        connect(torrent, lookup, false);
    }

    void connect(boolean torrent, boolean lookup, boolean manual) {
        connect(torrent, lookup, manual, COMMUNITY);
    }

    void connect(boolean torrent, boolean lookup, boolean manual, String channel) {
        try {
            byte[] id = torrent ? Metadata.hash(hash.getText()) : null;
            String original = name.getText();
            if (manual && original.isBlank()) throw new IllegalArgumentException("请填写种子原名");
            String[] address = seed.getText().strip().split(":", -1);
            if (address.length != 2 || address[0].isBlank()) throw new IllegalArgumentException("引导地址格式为 host:port");
            int port = Integer.parseInt(address[1]);
            if (port < 1 || port > 65535) throw new IllegalArgumentException("端口范围为 1–65535");
            stop();
            log.setText("");
            members.update(java.util.List.of());
            sidebar.setTitleAt(0,"参与者 (0)");
            sidebar.setSelectedIndex(torrent ? 1 : 0);
            reviews.setText("");
            input.setText("");
            rating.setText(torrent ? "等待查询评分…" : channel);
            room.setToolTipText(null);
            room.setText(torrent ? AzDhtCodec.bytesToUpperHex(id) : channel);
            status.setText("正在连接 " + seed.getText());
            active = new Session();
            active.start(address[0], port, id, lookup, manual ? original : null, channel);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(frame, e.getMessage());
        }
    }

    void send() {
        if (!send.isEnabled() || input.getText().isBlank()) return;
        try {
            active.chat.postMessage(nick.getText().strip(), input.getText().strip(), 0);
            input.setText("");
            if (active.sync != null) active.sync.posted();
            active.render();
            status.setText("已在本地发布，等待其他节点拉取");
        } catch (IllegalArgumentException e) {
            JOptionPane.showMessageDialog(frame, "消息过长，含昵称和协议字段最多 600 字节");
        }
    }

    final class Session {
        final ScheduledExecutorService pool = Executors.newScheduledThreadPool(18, r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        });
        final AzDhtNode node = new AzDhtNode(Integer.getInteger("port",0), AzDhtCodec.NW_BIGLYBT_MAIN);
        java.util.List<MsgSyncChatClient.ChatMessage> displayed = java.util.List.of();
        java.util.List<MsgSyncChatClient.Delivery> deliveryStates = java.util.List.of();
        MsgSyncChatClient chat;
        AzDhtNode v6;
        AzDhtNode primary;
        ChannelSync sync;
        final CompletableFuture<ChannelSync> ready = new CompletableFuture<>();
        volatile String state4 = "连接中", state6 = "关闭";
        volatile boolean closed;

        Session() throws SocketException {}

        void close() {
            closed = true;
            pool.shutdownNow();
            if (v6 != null) v6.close();
            node.close();
        }

        void ui(Runnable action) {
            invokeLater(() -> { if (active == this) action.run(); });
        }

        void start(String host, int port, byte[] id, boolean lookup, String original, String channel) {
            String host6 = System.getProperty("demo.seed6",host.equalsIgnoreCase("dht.biglybt.com") ? "dht6.biglybt.com" : "");
            if (ipv6.isSelected() && !host6.isEmpty()) {
                try {
                    v6 = new AzDhtNode(0,AzDhtCodec.NW_AZ_MAIN_V6);
                    state6 = "连接中";
                } catch (SocketException unavailable) { state6 = "不可用"; }
            }
            pool.scheduleWithFixedDelay(() -> ui(() -> {
                network.setText("IPv4 " + endpoint(node,state4) + "  ·  IPv6 " + endpoint(v6,state6));
                if (sync != null) status.setText(sync.summary());
            }),0,1,SECONDS);
            var first = new CompletableFuture<AzDhtNode>();
            pool.execute(() -> bootstrap(node,host,port,first,0));
            if (v6 != null) pool.execute(() -> bootstrap(v6,host6,Integer.getInteger("demo.port6",port),first,0));
            first.thenAcceptAsync(connected -> {
                primary = connected;
                if (id == null) { join(channel); return; }
                pool.execute(() -> query(id));
                if (!lookup && original == null) { ui(() -> status.setText("DHT 已连接")); return; }
                try {
                    if (lookup) ui(() -> status.setText("正在向 iTorrents 查询种子原名…"));
                    String title = lookup ? Metadata.lookup(id) : original;
                    join(TorrentCommentClient.getTorrentChannelKey(title,id,false));
                } catch (Exception e) {
                    ui(() -> status.setText("查询失败 · " + e.getMessage()));
                }
            }, pool);
        }

        void bootstrap(AzDhtNode transport, String host, int port, CompletableFuture<AzDhtNode> first, int retry) {
            try {
                var address = Arrays.stream(InetAddress.getAllByName(host))
                        .filter(a -> (a instanceof Inet6Address) == (transport == v6))
                        .findFirst().orElseThrow(() -> new UnknownHostException(host));
                var seedAddress = new InetSocketAddress(address,port);
                transport.bootstrap(seedAddress,4000);
                if (closed) return;
                if (transport == node) state4="已连接"; else state6="已连接";
                ready.thenAccept(engine -> {
                    if (transport != primary) chat.registerHandlers(transport);
                    engine.attach(transport,seedAddress);
                });
                first.complete(transport);
            } catch (Exception e) {
                if (closed) return;
                int delay = retry == 0 ? 3 : retry == 1 ? 12 : 60;
                String error = (e instanceof UnknownHostException ? "解析失败" : "未连通") + " · " + delay + " 秒后重试";
                if (transport == node) state4=error; else state6=error;
                ui(() -> { if (!first.isDone()) status.setText("等待引导 · " + e.getMessage()); });
                pool.schedule(() -> bootstrap(transport,host,port,first,retry+1),delay,SECONDS);
            }
        }

        String endpoint(AzDhtNode transport, String state) {
            if (transport == null || !"已连接".equals(state)) return state;
            int replies = sync == null ? 0 : (transport == node ? sync.v4Replies : sync.v6Replies).get();
            return "UDP " + transport.getPort() + " · DHT 联系人 " + transport.getKnownContacts().size()
                    + " · 同步响应 " + replies;
        }

        void query(byte[] id) {
            try {
                var result = new TorrentRatingClient(new DdbClient(primary)).getRatings(id, 64, 15000);
                var text = new StringBuilder();
                for (var entry : result.entries())
                    text.append(entry.score()).append(" / 5   ").append(entry.displayNickname())
                        .append("\n").append(entry.comment()).append("\n\n");
                ui(() -> {
                    rating.setText(result.count() == 0 ? "本次未查到评分" :
                        String.format("%.2f / 5   ·   %d 条评分", result.mean(), result.count()));
                    reviews.setText(text.toString());
                    reviews.setCaretPosition(0);
                });
            } catch (Exception e) {
                ui(() -> rating.setText("评分查询失败 · " + e.getMessage()));
            }
        }

        void join(String key) {
            chat = new MsgSyncChatClient(primary, key);
            ui(() -> {
                room.setText(key);
                room.setToolTipText("频道 · " + key);
                send.setEnabled(!Boolean.getBoolean("demo.readOnly"));
                input.setEnabled(send.isEnabled());
                status.setText("DHT 已连接 · 正在发现频道节点");
            });
            var engine = new ChannelSync(pool,chat);
            ready.complete(engine);
            ui(() -> sync = engine);
            pool.scheduleWithFixedDelay(() -> ui(this::render),1,1,SECONDS);
        }

        void render() {
            var messages = chat.getHistory(order.getSelectedIndex() == 1);
            var states = messages.stream().filter(m -> Arrays.equals(m.nodeUid(),chat.getNodeUid()))
                    .map(chat::delivery).toList();
            if (messages.equals(displayed) && states.equals(deliveryStates)) return;
            deliveryStates = states;
            var bar = chatScroll.getVerticalScrollBar();
            int scroll = bar.getValue();
            boolean follow = displayed.isEmpty() || scroll + bar.getVisibleAmount() >= bar.getMaximum() - 4;
            members.update(chat.getHistory(false));
            sidebar.setTitleAt(0,"参与者 (" + members.getRowCount() + ")");
            log.setText("");
            for (var m : messages) {
                try {
                    String text = m.getMessageText();
                    if (text == null || text.isBlank()) continue;
                    String author = m.getDisplayName();
                    String timestamp = MESSAGE_TIME.format(Instant.ofEpochMilli(chat.getMessageTimeMillis(m)));
                    String prefix = Arrays.equals(m.nodeUid(), chat.getNodeUid()) ? "" : "约 ";
                    String receipt = prefix.isEmpty() ? switch (chat.delivery(m)) {
                        case WAITING -> "  ·  等待节点拉取";
                        case OFFERED -> "  ·  已响应拉取，等待确认";
                        case ACKNOWLEDGED -> "  ·  对端已确认接收数据";
                        case EXPIRED -> "  ·  已离开传输缓存，未确认";
                    } : "";
                    log.message("[" + prefix + timestamp + "]  " + author
                            + (m.getOriginFlag() == 1 ? "  ·  评分" : "") + receipt,text);
                } catch (RuntimeException ignored) { /* Unsupported payload. */ }
            }
            displayed = messages;
            if (follow) log.setCaretPosition(log.getDocument().getLength());
            else ui(() -> bar.setValue(scroll));
        }
    }

    public static void main(String[] args) {
        invokeLater(() -> new ChatApp().show());
    }
}

