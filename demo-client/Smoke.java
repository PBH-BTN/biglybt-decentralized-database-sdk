import com.biglybt.sdk.*;
import java.util.*;
import javax.swing.*;
import java.util.function.BooleanSupplier;

class Smoke {
    static ChatApp app;
    static void await(BooleanSupplier condition) throws Exception {
        for (int i=0; i<150; i++) {
            boolean[] done = {false};
            SwingUtilities.invokeAndWait(() -> done[0] = condition.getAsBoolean());
            if (done[0]) return;
            Thread.sleep(100);
        }
        throw new AssertionError(app.status.getText()+" "+app.log.getText()+" "+app.reviews.getText());
    }

    static MsgSyncChatClient.ChatMessage message(int id, int daysAgo, Integer previous, Integer sequence) {
        byte[] key = java.nio.ByteBuffer.allocate(8).putLong(id).array();
        byte[] pre = previous == null ? null : java.nio.ByteBuffer.allocate(8).putLong(previous).array();
        byte[] body = MsgSyncChatClient.encodeBuddyPayload("day-" + id, "test", pre, sequence, 0, false, false);
        return new MsgSyncChatClient.ChatMessage(new byte[8], key, body, null, daysAgo * 86400,
                new byte[0], null, null, null);
    }

    static void assertOrder(int... ids) {
        String text = app.log.getText();
        int last = -1;
        for (int id : ids) {
            int pos = text.indexOf("day-" + id);
            if (pos <= last || pos != text.lastIndexOf("day-" + id)) throw new AssertionError(text);
            last = pos;
        }
    }

    static void checkOrdering() {
        try {
            app.stop();
            app.active = app.new Session();
            var chat = new MsgSyncChatClient(app.active.node, "offline");
            app.active.chat = chat;
            chat.addLocalMessage(message(26, 1, null, null));
            chat.addLocalMessage(message(27, 0, null, null));
            app.active.render();
            assertOrder(26, 27);
            chat.addLocalMessage(message(25, 2, null, null));
            chat.addLocalMessage(message(26, 7, null, null));
            app.active.render();
            assertOrder(25, 26, 27);

            // Child arrives before its parent and has an older reported timestamp.
            chat.addLocalMessage(message(32, 5, 31, 101));
            chat.addLocalMessage(message(31, 3, null, 100));
            chat.addLocalMessage(message(33, 4, 31, 102));
            app.active.render();
            app.order.setSelectedIndex(1);
            assertOrder(32, 33, 31, 25, 26, 27);
            app.order.setSelectedIndex(0);
            assertOrder(31, 32, 33, 25, 26, 27);
            var reply = chat.postMessage("test", "reply", 0).decodePayload();
            if (Bencode.asLong(reply.get("seq"), 0) != 106 ||
                    !Arrays.equals(Bencode.asBytes(reply.get("pre")), message(27,0,null,null).messageId()))
                throw new AssertionError("channel link");
            chat.addLocalMessage(message(40, 6, 41, 1));
            chat.addLocalMessage(message(41, 6, 40, 2));
            if (chat.getHistory(false).size() != 9) throw new AssertionError("cycle");
            for (int i = 100; i < 640; i++) chat.addLocalMessage(message(i, 8, null, null));
            if (chat.getHistory(false).size() != 512 || chat.getMessages().size() != 128)
                throw new AssertionError("retention");
            System.out.println("PASS ordering, late history, deduplication, channel links and retention");
        } catch (java.net.SocketException e) {
            throw new AssertionError(e);
        } finally {
            app.stop();
        }
    }

    static void checkDualStack(AzDhtNode peer) throws Exception {
        String target = "BiglyBT: Language: en";
        try (var peer6 = new AzDhtNode(0, AzDhtCodec.NW_AZ_MAIN_V6)) {
            System.setProperty("demo.seed6","::1");
            System.setProperty("demo.port6",String.valueOf(peer6.getPort()));
            var chat4 = new MsgSyncChatClient(peer,target);
            var chat6 = new MsgSyncChatClient(peer6,target);
            chat4.postMessage("same","IPv4 message",0);
            chat6.postMessage("same","IPv6 message",0);
            chat4.registerInDht(1000);
            chat6.registerInDht(1000);
            SwingUtilities.invokeAndWait(() -> {
                app.log.setText("");
                String encoded="chat:?BiglyBT%3A%20Language%3A%20en";
                app.log.message("link",encoded+"\nchat:?BiglyBT: Language: en\nhttps://example.org/test.");
                String text=app.log.getText().replace("\r","");
                if (!encoded.equals(app.log.linkAt(text.indexOf("chat:?"))) ||
                        !"chat:?BiglyBT: Language: en".equals(app.log.linkAt(text.lastIndexOf("en\n"))) ||
                        !"https://example.org/test".equals(app.log.linkAt(text.indexOf("https:"))))
                    throw new AssertionError("link parsing: "+text);
                app.log.activate(encoded);
            });
            await(() -> app.log.getText().contains("IPv4 message") && app.log.getText().contains("IPv6 message"));
            SwingUtilities.invokeAndWait(() -> {
                if (!target.equals(app.room.getText()) || app.members.getRowCount()!=2)
                    throw new AssertionError("channel or participant identity");
                System.out.println("PASS links, IPv4 + IPv6 shared channel, same-name participants");
            });
            var repeat=app.active.chat.syncWithPeer(peer.getLocalAddress(),2000);
            if (!repeat.messages().isEmpty()) throw new AssertionError("duplicate sync");
            System.out.println("PASS repeat sync skipped existing messages");
            // Independent receivers learn the sender only from its sync requests.
            var workers = java.util.concurrent.Executors.newScheduledThreadPool(6);
            try {
                var r4 = new ChannelSync(workers,chat4);
                var r6 = new ChannelSync(workers,chat6);
                r4.attach(peer,peer.getLocalAddress());
                r6.attach(peer6,peer6.getLocalAddress());
                SwingUtilities.invokeAndWait(() -> {
                    app.input.setText("automatic reverse pull");
                    app.send.doClick();
                });
                for (var receiver : List.of(chat4,chat6)) {
                    await(() -> receiver.getMessages().stream().anyMatch(m ->
                            "automatic reverse pull".equals(m.getMessageText()) && MsgSyncChatClient.verifyMessageSignature(m)));
                }
                await(() -> app.log.getText().contains("对端已确认接收数据"));
                System.out.println("PASS independent IPv4 and IPv6 receivers automatically pulled the UI post");
            } finally {
                workers.shutdownNow();
            }
        } finally {
            System.clearProperty("demo.seed6");
            System.clearProperty("demo.port6");
        }
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("demo.hidden","true");
        var info = Map.of("name","测试");
        byte[] id = AzDhtCodec.sha1(Bencode.encode(info));
        byte[] data = Bencode.encode(Map.of("info",info));
        if (!Metadata.name(data,id).equals("测试")) throw new AssertionError();
        try { Metadata.name(data,new byte[20]); throw new AssertionError(); }
        catch (java.io.IOException expected) {}
        try (var peer = new AzDhtNode(0, AzDhtCodec.NW_BIGLYBT_MAIN)) {
            new TorrentRatingClient(new DdbClient(peer)).putRating(id,4,"Alice","good",1000);
            for (String key : List.of(ChatApp.TEST_CHANNEL, ChatApp.COMMUNITY,
                    TorrentCommentClient.getTorrentChannelKey("测试",id,false))) {
                boolean torrent = key.startsWith("Download:");
                var chat = new MsgSyncChatClient(peer,key);
                chat.postMessage("Alice","hello",0);
                chat.registerInDht(1000);
                SwingUtilities.invokeAndWait(() -> {
                    if (app == null) {
                        app = new ChatApp();
                        app.seed.setText("127.0.0.1:"+peer.getPort());
                        app.show();
                        if (!"按时间".equals(app.order.getSelectedItem())) throw new AssertionError("default ordering");
                        return;
                    }
                    app.seed.setText("127.0.0.1:"+peer.getPort());
                    app.hash.setText(HexFormat.of().formatHex(id));
                    app.name.setText("测试");
                    if (key.equals(ChatApp.COMMUNITY)) app.community.doClick();
                    else app.connect(torrent,false,torrent);
                });
                await(() -> app.room.getText().equals(key) && app.log.getText().contains("hello") && (!torrent || app.reviews.getText().contains("good")));
                SwingUtilities.invokeAndWait(() -> {
                    app.input.setText("收到");
                    app.send.doClick();
                });
                await(() -> app.log.getText().matches(
                        "(?s).*\\[约 [0-9-]{10} [0-9:]{8}\\]  Alice.*\\[[0-9-]{10} [0-9:]{8}\\]  访客.*"));
                var hello = chat.getMessages().get(0);
                // A successful outgoing sync alone cannot mark our own message as delivered.
                await(() -> app.log.getText().contains("等待节点拉取"));
                var reply = chat.syncWithPeer(app.active.node.getLocalAddress(),3000);
                if (reply.messages().stream().noneMatch(m -> "收到".equals(m.getMessageText()))) throw new AssertionError();
                await(() -> app.log.getText().contains("对端已确认接收数据"));
                var pre = Bencode.asBytes(reply.messages().stream().filter(m -> "收到".equals(m.getMessageText()))
                        .findFirst().orElseThrow().decodePayload().get("pre"));
                if (!Arrays.equals(pre, Arrays.copyOf(hello.signature(), 12))) throw new AssertionError("native pre");
                System.out.println("PASS "+key+" "+app.rating.getText());
            }
            checkDualStack(peer);
            SwingUtilities.invokeAndWait(Smoke::checkOrdering);
        } finally {
            SwingUtilities.invokeAndWait(() -> { if (app != null) { app.stop(); app.frame.dispose(); } });
        }
    }
}


