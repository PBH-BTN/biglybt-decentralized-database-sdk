import javax.swing.*;
import com.biglybt.sdk.*;

class PublicSmoke {
    static ChatApp app;
    static int verified;
    static boolean both;
    static final boolean requireBoth = Boolean.getBoolean("demo.requireBoth");
    public static void main(String[] args) throws Exception {
        System.setProperty("demo.hidden","true");
        System.setProperty("demo.readOnly","true");
        try {
            SwingUtilities.invokeAndWait(() -> {
                app = new ChatApp();
                app.showWindow();
                app.connect(false,false,false,System.getProperty("demo.channel",ChatApp.COMMUNITY));
            });
            for (int i=0;i<24 && (verified<45 || requireBoth && !both);i++) {
                Thread.sleep(5000);
                SwingUtilities.invokeAndWait(() -> {
                    var chat = app.active.chat;
                    if (chat != null) {
                        verified = 0;
                        for (var msg : chat.getMessages()) {
                            var text = msg.getMessageText();
                            if (text != null && !text.isBlank() && app.log.getText().contains(text)
                                    && MsgSyncChatClient.verifyMessageSignature(msg)) verified++;
                        }
                    }
                    var sync = app.active.sync;
                    both = sync != null && sync.v4Replies.get() > 0 && sync.v6Replies.get() > 0;
                    System.out.println(app.network.getText()+" "+app.status.getText()+" verified and rendered="+verified
                            +" participants="+app.members.getRowCount());
                });
            }
            if (requireBoth && !both) throw new AssertionError("No sync replies on one transport");
            if (verified==0) throw new AssertionError("No verified public messages");
            SwingUtilities.invokeAndWait(() -> {
                if (app.members.getRowCount()==0) throw new AssertionError("participant list empty");
                app.order.setSelectedIndex(1);
                var chat = app.active.chat;
                long previous = Long.MIN_VALUE;
                for (var msg : chat.getHistory(true)) {
                    long time = chat.getMessageTimeMillis(msg);
                    if (time < previous) throw new AssertionError("time order");
                    previous = time;
                }
                app.order.setSelectedIndex(0);
                var seen = new java.util.HashSet<String>();
                var ids = new java.util.HashSet<String>();
                for (var msg : chat.getHistory(false)) ids.add(AzDhtCodec.bytesToHex(msg.conversationId()));
                int links = 0;
                for (var msg : chat.getHistory(false)) {
                    var payload = msg.decodePayload();
                    byte[] pre = payload == null ? null : Bencode.asBytes(payload.get("pre"));
                    if (pre != null && ids.contains(AzDhtCodec.bytesToHex(pre))) {
                        if (!seen.contains(AzDhtCodec.bytesToHex(pre))) throw new AssertionError("pre order");
                        links++;
                    }
                    seen.add(AzDhtCodec.bytesToHex(msg.conversationId()));
                }
                System.out.println("PASS time order, checked channel links=" + links);
            });
        } finally {
            SwingUtilities.invokeAndWait(() -> { app.stop(); app.frame.dispose(); });
        }
    }
}


