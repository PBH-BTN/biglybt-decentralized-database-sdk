import com.biglybt.sdk.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static java.util.concurrent.TimeUnit.SECONDS;

/** DHT lookups refresh a bounded channel peer cache independently of message pulls. */
final class ChannelSync {
    private static final class Peer {
        final AzDhtNode transport;
        final InetSocketAddress address;
        volatile long discovered, success, next;
        final AtomicBoolean busy = new AtomicBoolean();
        Peer(AzDhtNode transport, InetSocketAddress address) {
            this.transport = transport;
            this.address = address;
        }
    }
    final ScheduledExecutorService pool;
    final MsgSyncChatClient chat;
    final byte[] key;
    final Map<InetSocketAddress, Peer> peers = new ConcurrentHashMap<>();
    private final Map<AzDhtNode,InetSocketAddress> seeds = new ConcurrentHashMap<>();
    private final AtomicLong posted = new AtomicLong();
    final AtomicInteger running = new AtomicInteger();
    final AtomicInteger v4Replies = new AtomicInteger(), v6Replies = new AtomicInteger();
    final AtomicInteger successes = new AtomicInteger();
    final AtomicInteger attempts = new AtomicInteger();

    ChannelSync(ScheduledExecutorService pool, MsgSyncChatClient chat) {
        this.pool = pool;
        this.chat = chat;
        key = AzDhtCodec.sha1(chat.getKeys().dhtListenKey());
        chat.onPullHint((node,addr) -> {
            var seed = seeds.get(node);
            if (seed == null || !allowed(node,seed,addr)) return;
            add(node,seed,addr);
            Peer peer = peers.get(addr);
            if (peer != null && System.currentTimeMillis()-peer.success > 5000) peer.next = -1;
        });
        pool.scheduleWithFixedDelay(this::pull,0,1,SECONDS);
    }

    void posted() {
        long now = System.currentTimeMillis();
        posted.set(now);
        // A sync request advertises the updated message set and opens the UDP path
        // for a reverse pull. Prefer a few peers that actually answered recently.
        peers.values().stream().filter(p -> p.success > now-120000)
                .sorted(Comparator.comparingLong((Peer p) -> p.success).reversed()).limit(5)
                .forEach(p -> p.next = -1);
        pool.execute(this::pull);
    }

    void attach(AzDhtNode node, InetSocketAddress seed) {
        seeds.put(node,seed);
        if (!Boolean.getBoolean("demo.readOnly"))
            pool.scheduleWithFixedDelay(() -> chat.registerInDht(node,1500),10,600,SECONDS);
        pool.execute(() -> {
            // Target the channel directly instead of walking only our local neighborhood.
            try { node.findNode(seed,key,2000); } catch (Exception ignored) {}
        });
        refresh(node,seed,new HashSet<>(),0);
    }

    private void refresh(AzDhtNode node, InetSocketAddress seed, Set<InetSocketAddress> queried, int round) {
        if (pool.isShutdown()) return;
        var targets = node.findClosestContacts(key,20).stream().map(AzDhtCodec.Contact::address)
                .filter(a -> !queried.contains(a)).filter(a -> allowed(node,seed,a)).limit(3).toList();
        queried.addAll(targets);
        var tasks = new ArrayList<CompletableFuture<Void>>();
        for (var target : targets) {
            tasks.add(CompletableFuture.runAsync(() -> {
                try {
                    var result = node.findValue(target,key,0,32,1800);
                    for (var value : result.values()) {
                        if (value.originator() == null) continue;
                        var entry = Bencode.asDict(Bencode.decode(value.value()));
                        if (entry == null || Bencode.asBytes(entry.get("u")) == null) continue;
                        add(node,seed,value.originator().address());
                    }
                } catch (Exception ignored) { /* stale contact or unsupported record */ }
            },pool));
        }
        CompletableFuture.allOf(tasks.toArray(CompletableFuture[]::new)).thenRun(() -> {
            if (pool.isShutdown()) return;
            if (!targets.isEmpty() && round < 3) refresh(node,seed,queried,round+1);
            else pool.schedule(() -> refresh(node,seed,new HashSet<>(),0),peers.isEmpty()?4:35,SECONDS);
        });
    }

    private boolean allowed(AzDhtNode node, InetSocketAddress seed, InetSocketAddress addr) {
        var ip = addr.getAddress();
        if (ip == null || addr.getPort()==0 || addr.equals(node.getLocalAddress())
                || ip.isAnyLocalAddress() || ip.isMulticastAddress() || ip.isLinkLocalAddress()) return false;
        if ((ip instanceof Inet6Address) != (node.getNetwork()==AzDhtCodec.NW_AZ_MAIN_V6)) return false;
        if (seed.getAddress().isLoopbackAddress()) return ip.isLoopbackAddress();
        if (ip.isLoopbackAddress()) return false;
        return seed.getAddress().isSiteLocalAddress() || (!ip.isSiteLocalAddress()
                && !(ip instanceof Inet6Address && (ip.getAddress()[0]&0xfe)==0xfc));
    }

    private void add(AzDhtNode node, InetSocketAddress seed, InetSocketAddress addr) {
        if (!allowed(node,seed,addr) || peers.size()>=256 && !peers.containsKey(addr)) return;
        peers.computeIfAbsent(addr,a -> new Peer(node,a)).discovered = System.currentTimeMillis();
    }

    private synchronized void pull() {
        long now = System.currentTimeMillis();
        peers.values().removeIf(p -> now - Math.max(p.discovered,p.success) > 300_000 && !p.busy.get());
        var due = peers.values().stream().filter(p -> !p.busy.get() && p.next <= now)
                .sorted(Comparator.comparingLong(p -> p.next)).limit(Math.max(0,8-running.get())).toList();
        for (Peer peer : due) {
            if (!peer.busy.compareAndSet(false,true)) continue;
            running.incrementAndGet();
            pool.execute(() -> {
                try {
                    attempts.incrementAndGet();
                    var reply = chat.syncWithPeer(peer.transport,peer.address,3500);
                    if (reply.status()!=MsgSyncChatClient.STATUS_OK) return;
                    successes.incrementAndGet();
                    (peer.address.getAddress() instanceof Inet6Address ? v6Replies : v4Replies).incrementAndGet();
                    peer.success = System.currentTimeMillis();
                    boolean catchUp = reply.moreRemain() && !reply.messages().isEmpty();
                    peer.next = posted.get() > now ? -1 : peer.success + (catchUp ? 2000 : 30000);
                    if (reply.suggestedNode()!=null) {
                        var contact = Bencode.asDict(reply.suggestedNode().get("c"));
                        if (contact == null) return;
                        byte[] address = Bencode.asBytes(contact.get("a"));
                        int port = Bencode.asInt(contact.get("p"),0);
                        if (address!=null && (address.length==4 || address.length==16))
                            add(peer.transport,peer.address,new InetSocketAddress(InetAddress.getByAddress(address),port));
                    }
                } catch (Exception ignored) { /* retry after cooldown */ }
                finally {
                    if (peer.success < now && peer.next <= now) peer.next = System.currentTimeMillis()+90000;
                    peer.busy.set(false);
                    running.decrementAndGet();
                }
            });
        }
    }

    String summary() {
        long cutoff = System.currentTimeMillis()-120000;
        long recent = peers.values().stream().filter(p->p.success>cutoff).count();
        return "频道节点 " + peers.size() + "  ·  近两分钟响应 " + recent
                + "  ·  拉取成功 " + successes.get() + "/" + attempts.get() + "  ·  消息 " + chat.getHistory(false).size();
    }
}
