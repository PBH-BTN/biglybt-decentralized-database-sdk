use std::env;
use std::net::SocketAddr;
use std::thread;
use std::time::Duration;

use biglybt_sdk::azdht::{
    compute_ipv6_seed_hack_node_id, compute_node_id, compute_random_id, resolve_addr, AzDhtNode,
    BufReader, BufWriter, ReplyHeader, RequestHeader, ACT_REPLY_PING, ACT_REQUEST_PING,
    DEFAULT_FLAGS2, GF_NONE, NW_AZ_MAIN, NW_BIGLYBT_MAIN, PROTO_AZ_MAIN, PROTO_BIGLYBT,
    VENDOR_ID_AELITIS,
};
use biglybt_sdk::bencode::{self, Value};
use biglybt_sdk::comments;
use biglybt_sdk::crypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, derive_channel_keys, from_hex, gzip_compress,
    gzip_decompress, md5, p192v2_n, sha1, to_hex_lower, verify_sha1_der, BloomFilterAddOnly,
    EcKeyPair, EcPoint, HANDLER_BASE_KEY_BYTES,
};
use biglybt_sdk::ddb::DdbClient;
use biglybt_sdk::msgsync::{MsgSyncChannel, ORIGIN_RATINGS, ORIGIN_USER};
use biglybt_sdk::rating;
use biglybt_sdk::tags;

fn parse_flag(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn parse_infohash(s: &str) -> Result<[u8; 20], String> {
    let bytes = from_hex(s)?;
    if bytes.len() != 20 {
        return Err(format!("infohash must be 40 hex chars (20 bytes), got {} bytes", bytes.len()));
    }
    let mut h = [0u8; 20];
    h.copy_from_slice(&bytes);
    Ok(h)
}

pub fn run_selftest() -> Result<(), String> {
    // 1. SHA-1 & MD5 standard vectors
    assert_eq!(to_hex_lower(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(to_hex_lower(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(to_hex_lower(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(to_hex_lower(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        to_hex_lower(&sha1(b"com.vuze.plugins.azmsgsync.MsgSyncHandler")),
        to_hex_lower(&HANDLER_BASE_KEY_BYTES)
    );
    println!("[PASS] SHA-1, MD5, HANDLER_BASE_KEY_BYTES");

    // 2. Canonical Bencode (including BEP rating example)
    let rating_example = b"d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee";
    let decoded = bencode::decode(rating_example).map_err(|e| e.to_string())?;
    assert_eq!(bencode::encode(&decoded), rating_example);
    assert_eq!(decoded.get("s").and_then(|x| x.as_int()), Some(5));
    assert_eq!(decoded.get("c").and_then(|x| x.as_str()), Some("Clean, fast seed."));
    println!("[PASS] Canonical Bencode encode/decode");

    // 3. AES-128-CBC & AES-192-CBC roundtrip
    let key128 = [0x42u8; 16];
    let pt = b"Hello BiglyBT azmsgsync decentralized world!";
    let ct = aes_cbc_encrypt(&key128, pt)?;
    assert_eq!(aes_cbc_decrypt(&key128, &ct)?, pt);
    let key192 = [0x24u8; 24];
    let ct192 = aes_cbc_encrypt(&key192, pt)?;
    assert_eq!(aes_cbc_decrypt(&key192, &ct192)?, pt);
    println!("[PASS] AES-128-CBC & AES-192-CBC PKCS7");

    // 4. Gzip roundtrip (via libz)
    let long_text = b"BiglyBT azmsgsync gzip payload ".repeat(16);
    let gz = gzip_compress(&long_text)?;
    assert!(gz.len() < long_text.len());
    assert_eq!(gzip_decompress(&gz)?, long_text);
    println!("[PASS] Gzip compress/decompress ({} -> {} bytes)", long_text.len(), gz.len());

    // 5. prime192v2 generator & order check: n * G == O, ECDSA-SHA1 sign/verify
    let g = EcPoint::generator();
    assert!(g.is_on_curve(), "prime192v2 G must be on curve");
    let ng = g.mul(&p192v2_n());
    assert!(ng.infinity, "prime192v2 n*G must equal point at infinity");
    let kp = EcKeyPair::generate();
    let msg = b"prime192v2 ECDSA-SHA1 signature test";
    let sig = kp.sign_sha1_der(msg);
    assert!(verify_sha1_der(&kp.pub_bytes(), msg, &sig), "ECDSA signature must verify");
    assert!(!verify_sha1_der(&kp.pub_bytes(), b"tampered", &sig), "tampered ECDSA must fail");
    println!("[PASS] prime192v2 (n*G = O) & ECDSA-SHA1 ASN.1 DER");

    // 6. Channel key derivation BEP test vectors (bep_biglybt_msgsync.rst)
    let vectors = [
        (
            "BiglyBT: General: Help",
            "ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed",
            "ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed",
            "5486c483a44d935fc80568ecdb671cb4",
        ),
        (
            "General: Help",
            "dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5",
            "dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5",
            "b89f28a2e65166b69149b3363f397fab",
        ),
        (
            "BiglyBT: General: Announce",
            "6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a",
            "6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a",
            "4d280f4fbcac7fcc2f654dcd0479f4b1",
        ),
        (
            "BiglyBT: Beta: Chat",
            "e6b49e17aab005d79a14e71495334f38b239d668",
            "e6b59e17aab005d79a14e71495334f38b239d668",
            "c9ce5b1301ef0487c12435915be3c6f6",
        ),
    ];
    for (name, exp_listen, exp_peek, exp_sec) in &vectors {
        let k = derive_channel_keys(name.as_bytes());
        assert_eq!(to_hex_lower(&k.dht_listen_key), *exp_listen, "listen key mismatch for {}", name);
        assert_eq!(to_hex_lower(&k.peek_xfer_key), *exp_peek, "peek key mismatch for {}", name);
        assert_eq!(to_hex_lower(&k.general_secret), *exp_sec, "secret mismatch for {}", name);
    }
    println!("[PASS] Channel key derivation (all 4 BEP test vectors)");

    // 7. BloomFilterAddOnly exact wraparound & bencode roundtrip
    let mut bf = BloomFilterAddOnly::new(513);
    bf.add(b"msg-alpha");
    bf.add(b"msg-beta");
    assert!(bf.contains(b"msg-alpha"));
    assert!(bf.contains(b"msg-beta"));
    let bf_v = bf.to_bencode_value();
    let bf2 = BloomFilterAddOnly::from_bencode_value(&bf_v)?;
    assert_eq!(bf, bf2);
    assert!(bf2.contains(b"msg-alpha"));
    println!("[PASS] BloomFilterAddOnly");

    // 8. PRUDP / AzDHT v54/v55 header byte sizes (44B request IPv4, 30B reply)
    let addr_v4: SocketAddr = "127.0.0.1:6881".parse().unwrap();
    let mut w = BufWriter::new();
    let req_h = RequestHeader {
        connection_id: 0x8000_1234_5678_9abcu64 as i64,
        action: ACT_REQUEST_PING,
        transaction_id: 42,
        protocol_version: PROTO_BIGLYBT,
        vendor_id: VENDOR_ID_AELITIS,
        network: NW_BIGLYBT_MAIN,
        originator_version: PROTO_BIGLYBT,
        originator_address: addr_v4,
        originator_instance_id: 99,
        originator_time: 1_700_000_000_000,
        flags: GF_NONE,
        flags2: DEFAULT_FLAGS2,
    };
    req_h.write(&mut w);
    assert_eq!(w.buf.len(), 44, "IPv4 request header must be 44 bytes");
    let mut r = BufReader::new(&w.buf);
    let parsed_req = RequestHeader::read(&mut r)?;
    assert_eq!(parsed_req.action, ACT_REQUEST_PING);
    assert_eq!(parsed_req.network, NW_BIGLYBT_MAIN);

    let mut wr = BufWriter::new();
    let rep_h = ReplyHeader {
        action: ACT_REPLY_PING,
        transaction_id: 42,
        connection_id: req_h.connection_id,
        protocol_version: PROTO_AZ_MAIN,
        vendor_id: VENDOR_ID_AELITIS,
        network: NW_AZ_MAIN,
        target_instance_id: 100,
        flags: GF_NONE,
        flags2: DEFAULT_FLAGS2,
        processing_time: 1,
    };
    rep_h.write(&mut wr);
    assert_eq!(wr.buf.len(), 30, "reply header must be 30 bytes");
    let mut rr = BufReader::new(&wr.buf);
    let parsed_rep = ReplyHeader::read(&mut rr)?;
    assert_eq!(parsed_rep.action, ACT_REPLY_PING);

    // Node ID & anti-spoof smoke
    let _nid = compute_node_id(addr_v4.ip(), 6881, PROTO_BIGLYBT);
    let _v6hack = compute_ipv6_seed_hack_node_id();
    let sk = [0x11u8; 16];
    let rid1 = compute_random_id(&sk, addr_v4.ip());
    let rid2 = compute_random_id(&sk, addr_v4.ip());
    assert_eq!(rid1, rid2);
    println!("[PASS] PRUDP headers (44B req / 30B reply), Node ID, anti-spoof MD5");

    // 9. Tag blob encode/decode & synthetic filter
    let blob = tags::encode_tag_blob(&["Linux".into(), "iso".into(), "_hybrid_".into()]);
    let dec_tags = tags::decode_tag_blob(&blob);
    assert_eq!(dec_tags, vec!["linux", "iso", "_hybrid_"]);
    assert!(tags::is_synthetic_tag("_hybrid_"));
    assert!(!tags::is_synthetic_tag("linux"));
    println!("[PASS] Tag Exchange binary blob & synthetic tag filter");

    // 10. 2-node loopback integration test (DDB + Rating + Tags + Chat + Comments)
    let node_a = AzDhtNode::bind(0, NW_BIGLYBT_MAIN)?;
    let node_b = AzDhtNode::bind(0, NW_BIGLYBT_MAIN)?;
    let addr_a: SocketAddr = format!("127.0.0.1:{}", node_a.local_addr.port()).parse().unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{}", node_b.local_addr.port()).parse().unwrap();
    let timeout = Duration::from_millis(1500);

    // PING
    let rtt = node_b.ping(addr_a, timeout)?;
    assert!(rtt.as_millis() < 1500);

    // DDB put/get
    let ddb_a = DdbClient::new(node_a.clone());
    let ddb_b = DdbClient::new(node_b.clone());
    let stored = ddb_a.put_single(b"selftest:ddb:key", b"hello-biglybt-ddb", &[addr_b], timeout)?;
    assert!(stored >= 1, "DDB put should store to peer");
    let vals = ddb_b.get(b"selftest:ddb:key", 8, &[addr_a], timeout);
    assert!(vals.iter().any(|v| v.value == b"hello-biglybt-ddb"), "DDB get must return value");

    // Ratings put/get
    let ih = parse_infohash("0123456789ABCDEF0123456789ABCDEF01234567")?;
    let r_stored = rating::publish_rating(&ddb_a, &ih, 5, "Alice", "Clean seed", &[addr_b], timeout)?;
    assert!(r_stored >= 1);
    let r_agg = rating::fetch_ratings(&ddb_b, &ih, &[addr_a], timeout);
    assert_eq!(r_agg.count, 1);
    assert!((r_agg.mean_truncated_1dp - 5.0).abs() < 0.001);

    // Tags put/get
    let t_stored = tags::publish_tags(
        &ddb_a,
        &ih,
        "Ubuntu ISO",
        &["linux".into(), "iso".into(), "_v2_".into()],
        &[addr_b],
        timeout,
    )?;
    assert!(t_stored >= 1);
    let (recs, merged) = tags::fetch_tags(&ddb_b, &ih, &[addr_a], timeout);
    assert!(!recs.is_empty());
    assert!(merged.contains(&"linux".to_string()));
    assert!(!merged.contains(&"_v2_".to_string()), "synthetic tags must be filtered");

    // Chat azmsgsync + Peek + Comments cross-post
    let chan_name = "BiglyBT: General: Help";
    let chan_a = MsgSyncChannel::new(node_a.clone(), chan_name);
    let chan_b = MsgSyncChannel::new(node_b.clone(), chan_name);
    let m1 = chan_a.post_message("Alice", "Hello from Rust SDK node A!", ORIGIN_USER)?;
    assert!(m1.verify_signature(), "chat msg ECDSA signature must verify");
    let peek = chan_b.peek(addr_a, timeout)?;
    assert_eq!(peek.msg_count, 1);
    let synced = chan_b.sync_with_peer(addr_a, timeout)?;
    assert_eq!(synced, 1);
    assert_eq!(chan_b.messages().len(), 1);
    let (nick, text, _, origin) = chan_b.messages()[0].decode_payload().unwrap();
    assert_eq!(nick, "Alice");
    assert_eq!(text, "Hello from Rust SDK node A!");
    assert_eq!(origin, Some(ORIGIN_USER));

    // Per-torrent comment key & cross-post
    let (_cs, cmsg) = comments::post_rating_and_crosspost(
        &node_a,
        "Ubuntu ISO",
        &ih,
        false,
        4,
        "Bob",
        "Fast!",
        &[addr_b],
        timeout,
    )?;
    let cm = cmsg.expect("public torrent must create cross-post");
    let (_, ctext, _, corigin) = cm.decode_payload().unwrap();
    assert_eq!(ctext, "Rating: 4, Fast!");
    assert_eq!(corigin, Some(ORIGIN_RATINGS));
    assert!(comments::torrent_chat_key("Secret", &ih, true).is_none());

    node_a.shutdown();
    node_b.shutdown();
    println!("[PASS] 2-node loopback integration (PING + DDB + Rating + Tags + Chat + Peek + Comments)");
    println!("SELFTEST_OK");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: biglybt-sdk <selftest|daemon|ping|ddb-put|ddb-get|rating-put|rating-get|tags-put|tags-get|chat-send|chat-sync> [options]");
        std::process::exit(1);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    let port: u16 = parse_flag(rest, "--port").and_then(|s| s.parse().ok()).unwrap_or(0);
    let network: i32 = parse_flag(rest, "--network").and_then(|s| s.parse().ok()).unwrap_or(NW_BIGLYBT_MAIN);
    let timeout = Duration::from_secs(parse_flag(rest, "--wait").and_then(|s| s.parse().ok()).unwrap_or(5));

    let res: Result<(), String> = match cmd {
        "selftest" => run_selftest(),
        "ping" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let node = AzDhtNode::bind(port, network)?;
            let rtt = node.ping(bs, timeout)?;
            println!("PONG {} rtt={}ms", bs, rtt.as_millis());
            node.shutdown();
            Ok(())
        })(),
        "daemon" => (|| {
            let node = AzDhtNode::bind(port, network)?;
            println!("DAEMON listening={} network={} id={}", node.local_addr, network, to_hex_lower(&node.self_id));
            let bootstrap: Vec<SocketAddr> = parse_flag(rest, "--bootstrap")
                .and_then(|s| resolve_addr(&s).ok())
                .into_iter()
                .collect();
            for &b in &bootstrap {
                node.add_contact(b);
                let _ = node.ping(b, Duration::from_secs(3));
            }
            let chan = parse_flag(rest, "--channel").map(|c| {
                let ch = MsgSyncChannel::new(node.clone(), &c);
                let _ = ch.register_dht(&bootstrap, Duration::from_secs(3));
                println!("CHANNEL '{}' listen_key={}", c, to_hex_lower(&ch.keys.dht_listen_key));
                ch
            });
            let _nick = parse_flag(rest, "--nick").unwrap_or_else(|| "rust-sdk".into());
            let dur = parse_flag(rest, "--duration").and_then(|s| s.parse::<u64>().ok());
            if let Some(secs) = dur {
                thread::sleep(Duration::from_secs(secs));
            } else {
                loop {
                    thread::sleep(Duration::from_secs(1));
                    let _ = &chan;
                }
            }
            node.shutdown();
            Ok(())
        })(),
        "ddb-put" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let key = parse_flag(rest, "--key").ok_or("missing --key")?;
            let val = parse_flag(rest, "--value").ok_or("missing --value")?;
            let flags: u16 = parse_flag(rest, "--flags").and_then(|s| s.parse().ok()).unwrap_or(0);
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let n = ddb.put(key.as_bytes(), val.as_bytes(), flags, &[bs], timeout)?;
            println!("DDB_PUT key='{}' stored={} flags={}", key, n, flags);
            node.shutdown();
            Ok(())
        })(),
        "ddb-get" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let key = parse_flag(rest, "--key").ok_or("missing --key")?;
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let vals = ddb.get(key.as_bytes(), 32, &[bs], timeout);
            println!("DDB_GET key='{}' count={}", key, vals.len());
            for v in vals {
                println!("  from={} len={} data={:?}", v.originator.addr, v.value.len(), String::from_utf8_lossy(&v.value));
            }
            node.shutdown();
            Ok(())
        })(),
        "rating-put" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let ih = parse_infohash(&parse_flag(rest, "--infohash").ok_or("missing --infohash")?)?;
            let score: i64 = parse_flag(rest, "--score").ok_or("missing --score")?.parse().map_err(|e| format!("{}", e))?;
            let nick = parse_flag(rest, "--nick").unwrap_or_else(|| "Anonymous".into());
            let comment = parse_flag(rest, "--comment").unwrap_or_default();
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let n = rating::publish_rating(&ddb, &ih, score, &nick, &comment, &[bs], timeout)?;
            println!("RATING_PUT stored={} score={} nick='{}'", n, score, nick);
            node.shutdown();
            Ok(())
        })(),
        "rating-get" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let ih = parse_infohash(&parse_flag(rest, "--infohash").ok_or("missing --infohash")?)?;
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let agg = rating::fetch_ratings(&ddb, &ih, &[bs], timeout);
            println!("RATING_GET count={} mean={:.1}", agg.count, agg.mean_truncated_1dp);
            for e in agg.entries {
                println!("  score={} nick='{}' comment='{}'", e.score, e.nick, e.comment);
            }
            node.shutdown();
            Ok(())
        })(),
        "tags-put" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let ih = parse_infohash(&parse_flag(rest, "--infohash").ok_or("missing --infohash")?)?;
            let title = parse_flag(rest, "--title").ok_or("missing --title")?;
            let tag_list: Vec<String> = parse_flag(rest, "--tags")
                .ok_or("missing --tags")?
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let n = tags::publish_tags(&ddb, &ih, &title, &tag_list, &[bs], timeout)?;
            println!("TAGS_PUT stored={} title='{}' tags={:?}", n, title, tag_list);
            node.shutdown();
            Ok(())
        })(),
        "tags-get" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let ih = parse_infohash(&parse_flag(rest, "--infohash").ok_or("missing --infohash")?)?;
            let node = AzDhtNode::bind(port, network)?;
            let ddb = DdbClient::new(node.clone());
            let (recs, merged) = tags::fetch_tags(&ddb, &ih, &[bs], timeout);
            println!("TAGS_GET records={} merged={:?}", recs.len(), merged);
            node.shutdown();
            Ok(())
        })(),
        "chat-send" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let channel = parse_flag(rest, "--channel").ok_or("missing --channel")?;
            let nick = parse_flag(rest, "--nick").unwrap_or_else(|| "Anonymous".into());
            let msg = parse_flag(rest, "--msg").ok_or("missing --msg")?;
            let wait_secs: u64 = parse_flag(rest, "--wait").and_then(|s| s.parse().ok()).unwrap_or(2);
            let rpc_timeout = timeout.min(Duration::from_secs(5));
            let node = AzDhtNode::bind(port, network)?;
            let chan = MsgSyncChannel::new(node.clone(), &channel);
            let _ = chan.register_dht(&[bs], rpc_timeout);
            let posted = chan.post_message(&nick, &msg, ORIGIN_USER)?;
            if let Some(p) = parse_flag(rest, "--peer") {
                let peer = resolve_addr(&p)?;
                let _ = chan.sync_with_peer(peer, rpc_timeout);
            } else {
                let own = node.self_contact().addr;
                for peer in chan.discover_peers(&[bs], rpc_timeout).into_iter()
                    .filter(|p| *p != own).take(3) {
                    let _ = chan.sync_with_peer(peer, rpc_timeout);
                }
            }
            println!(
                "CHAT_SEND channel='{}' msg_id={} nick='{}' listening={}",
                channel,
                to_hex_lower(&posted.msg_id),
                nick,
                node.local_addr
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if wait_secs > 0 {
                thread::sleep(Duration::from_secs(wait_secs));
            }
            let _ = Value::Int(0);
            node.shutdown();
            Ok(())
        })(),
        "chat-sync" => (|| {
            let bs = resolve_addr(&parse_flag(rest, "--bootstrap").ok_or("missing --bootstrap")?)?;
            let channel = parse_flag(rest, "--channel").ok_or("missing --channel")?;
            let node = AzDhtNode::bind(port, network)?;
            let chan = MsgSyncChannel::new(node.clone(), &channel);
            let mut peers: Vec<SocketAddr> = Vec::new();
            if let Some(p) = parse_flag(rest, "--peer") {
                peers.push(resolve_addr(&p)?);
            } else {
                peers = chan.discover_peers(&[bs], timeout.min(Duration::from_secs(2)));
            }
            let mut total = 0usize;
            for peer in peers {
                if let Ok(n) = chan.sync_with_peer(peer, timeout) {
                    total += n;
                    if total > 0 { break; }
                }
            }
            println!("CHAT_SYNC channel='{}' added={} total={}", channel, total, chan.messages().len());
            for m in chan.messages() {
                if let Some((n, t, _, o)) = m.decode_payload() {
                    println!("  [o={:?}] {}: {}", o, m.display_name(&n), t);
                }
            }
            node.shutdown();
            Ok(())
        })(),
        other => Err(format!("unknown subcommand '{}'", other)),
    };

    if let Err(e) = res {
        eprintln!("ERROR: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_selftest_all() {
        run_selftest().expect("selftest failed");
    }
}
