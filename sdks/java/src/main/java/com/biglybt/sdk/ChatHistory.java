package com.biglybt.sdk;

import com.biglybt.sdk.MsgSyncChatClient.ChatMessage;
import java.util.*;

/** Channel display history, independent of the smaller set retained for peer transfers. */
final class ChatHistory {
    private static final int LIMIT = 512;
    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private long nextOrder;
    private List<Entry> ordered;

    private record Entry(ChatMessage message, long time, long order, String previous, long sequence) {
        boolean timeOnly() { return previous == null && sequence == 0; }
    }

    private static final Comparator<Entry> TIME = Comparator.comparingLong(Entry::time)
            .thenComparingLong(Entry::order);
    private static final Comparator<Entry> SEQUENCE = Comparator.comparingLong(Entry::sequence)
            .thenComparing(TIME);

    void add(ChatMessage message, long time, Set<String> retained) {
        String id = message.idHex();
        if (entries.containsKey(id)) return;
        String previous = null;
        long sequence = 0;
        try {
            var payload = message.decodePayload();
            if (payload != null) {
                byte[] pre = Bencode.asBytes(payload.get("pre"));
                if (pre != null && (pre.length == 12 || pre.length == 8)) previous = AzDhtCodec.bytesToHex(pre);
                sequence = Bencode.asLong(payload.get("seq"), 0);
            }
        } catch (RuntimeException ignored) {
            // Non-Buddy payloads have no conversation ordering metadata.
        }
        if (entries.size() == LIMIT) {
            // A recent message may have arrived before a large backfill.
            var oldest = entries.values().stream().filter(e -> !retained.contains(e.message.idHex()))
                    .min(TIME).orElseThrow();
            entries.remove(oldest.message.idHex());
        }
        entries.put(id, new Entry(message, time, nextOrder++, previous, sequence));
        ordered = null;
    }

    long timeOf(ChatMessage message) {
        Entry entry = entries.get(message.idHex());
        return entry == null ? System.currentTimeMillis() - Math.max(0, message.ageSeconds()) * 1000L : entry.time;
    }

    List<ChatMessage> snapshot(boolean chronological) {
        var result = chronological ? new ArrayList<>(entries.values()) : ordered();
        if (chronological) result.sort(TIME);
        return result.stream().map(Entry::message).toList();
    }

    record Link(byte[] previous, Long sequence) {}

    Link nextLink() {
        var history = ordered();
        byte[] previous = null;
        long missing = 0;
        for (int i = history.size() - 1; i >= 0; i--) {
            Entry e = history.get(i);
            if (e.message.controlDict() != null) continue;
            if (previous == null) previous = e.message.conversationId();
            if (e.sequence > 0 && e.sequence < Long.MAX_VALUE - missing)
                return new Link(previous, e.sequence + missing + 1);
            missing++;
        }
        return new Link(previous, previous == null ? null : missing + 1);
    }

    private List<Entry> ordered() {
        if (ordered != null) return ordered;
        // Older SDKs used the 8-byte wire ID; native clients reference the 12-byte ID.
        Map<String, Entry> byId = new HashMap<>(entries);
        for (Entry e : entries.values())
            byId.put(AzDhtCodec.bytesToHex(e.message.conversationId()), e);
        Map<Entry, List<Entry>> children = new HashMap<>();
        Set<Entry> linked = new HashSet<>();
        for (Entry e : entries.values()) {
            Entry parent = byId.get(e.previous);
            if (parent != null) {
                children.computeIfAbsent(parent, k -> new ArrayList<>()).add(e);
                linked.add(e);
            }
        }
        var seen = new HashSet<Entry>();
        List<Entry> result = List.of();
        List<Entry> numbered = new ArrayList<>(), unnumbered = new ArrayList<>();
        for (Entry e : entries.values()) {
            if (linked.contains(e)) continue;
            if (children.containsKey(e)) result = merge(result, branch(e, children, seen));
            else (e.timeOnly() ? unnumbered : numbered).add(e);
        }
        // Only malformed cycles and their descendants can be unreachable from a root.
        for (Entry e : linked) if (!seen.contains(e)) numbered.add(e);
        numbered.sort(SEQUENCE);
        unnumbered.sort(TIME);
        ordered = merge(merge(result, numbered), unnumbered);
        return ordered;
    }

    private static List<Entry> branch(Entry root, Map<Entry, List<Entry>> children, Set<Entry> seen) {
        List<Entry> tail = List.of();
        seen.add(root);
        for (Entry child : children.getOrDefault(root, List.of()))
            tail = merge(tail, branch(child, children, seen));
        var result = new ArrayList<Entry>(tail.size() + 1);
        result.add(root);
        result.addAll(tail);
        return result;
    }

    // Merge only the heads: comparing arbitrary pairs would violate transitivity
    // when timestamp-only messages occur between two numbered messages.
    private static List<Entry> merge(List<Entry> a, List<Entry> b) {
        if (a.isEmpty()) return b;
        if (b.isEmpty()) return a;
        var result = new ArrayList<Entry>(a.size() + b.size());
        int i = 0, j = 0;
        while (i < a.size() && j < b.size()) {
            Entry x = a.get(i), y = b.get(j);
            var order = x.timeOnly() || y.timeOnly() ? TIME : SEQUENCE;
            if (order.compare(x, y) <= 0) result.add(a.get(i++));
            else result.add(b.get(j++));
        }
        result.addAll(a.subList(i, a.size()));
        result.addAll(b.subList(j, b.size()));
        return result;
    }
}
