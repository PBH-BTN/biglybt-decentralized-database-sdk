use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::azdht::{AzDhtNode, FLAG_SINGLE_VALUE};
use crate::bencode::{self, Value};
use crate::crypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, derive_channel_keys, gzip_compress, gzip_decompress,
    now_secs, random_bytes, sha1, verify_sha1_der, BloomFilterAddOnly, ChannelKeys, EcKeyPair,
};

#[path = "conversation.rs"]
mod conversation;

pub const MSGSYNC_VERSION: i64 = 5;
pub const MSGSYNC_MIN_VERSION: i64 = 4;
pub const MAX_MESSAGES: usize = 128;
pub const MAX_MESSAGE_SIZE: usize = 600;
pub const MAX_MESSAGE_REPLY_SIZE: usize = 4096;

pub const RT_SYNC_REQUEST: i64 = 0;
pub const RT_SYNC_REPLY: i64 = 1;
pub const RT_DH_REQUEST: i64 = 2;
pub const RT_DH_REPLY: i64 = 3;

pub const STATUS_OK: i64 = 1;
pub const STATUS_LOOPBACK: i64 = 2;

pub const ORIGIN_USER: i64 = 0;
pub const ORIGIN_RATINGS: i64 = 1;
pub const ORIGIN_SEED_REQ: i64 = 2;
pub const ORIGIN_SUBS: i64 = 3;
pub const ORIGIN_SEARCH: i64 = 4;

#[derive(Clone, Debug)]
pub struct ChatMessage {
    pub node_uid: [u8; 8],
    pub msg_id: [u8; 8],
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
    pub age_secs: i64,
    pub pub_key: Option<[u8; 49]>,
    pub contact: Option<SocketAddr>,
    pub contact_version: u8,
    pub created_at: i64,
}

impl ChatMessage {
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.content.len());
        out.extend_from_slice(&self.node_uid);
        out.extend_from_slice(&self.msg_id);
        out.extend_from_slice(&self.content);
        out
    }

    fn bloom_key(&self, salt: &[u8]) -> Vec<u8> {
        let mut key = self.signature.clone();
        for (byte, mask) in key.iter_mut().zip(salt) { *byte ^= mask; }
        key
    }

    pub fn verify_signature(&self) -> bool {
        match &self.pub_key {
            Some(pk) => verify_sha1_der(pk, &self.signable_bytes(), &self.signature),
            None => false,
        }
    }

    pub fn display_name(&self, nick: &str) -> String {
        if !nick.trim().is_empty() { return nick.to_owned(); }
        self.pub_key.map(|k| format!("{:02X}{:02X}{:02X}", k[8], k[9], k[10]))
            .unwrap_or_else(|| "000000".into())
    }

    pub fn to_bencode(&self) -> Value {
        self.encode_with_contact(self.contact, self.contact_version as i64)
    }

    fn encode_with_contact(&self, contact: Option<SocketAddr>, version: i64) -> Value {
        let now = now_secs();
        let age = (now - self.created_at).max(0);
        let mut pairs = vec![
            ("u", Value::Bytes(self.node_uid.to_vec())),
            ("i", Value::Bytes(self.msg_id.to_vec())),
            ("c", Value::Bytes(self.content.clone())),
            ("s", Value::Bytes(self.signature.clone())),
            ("a", Value::Int(age)),
            ("h", Value::Bytes(Vec::new())),
        ];
        if let Some(pk) = self.pub_key {
            pairs.push(("p", Value::Bytes(pk.to_vec())));
        }
        if let Some(addr) = contact {
            pairs.push(("k", encode_contact_map(addr, version)));
        }
        Value::Dict(bencode::dict_from_pairs(pairs))
    }

    pub fn from_bencode(v: &Value) -> Result<Self, String> {
        let u = v.get("u").and_then(|x| x.as_bytes()).ok_or("missing u")?;
        let i = v.get("i").and_then(|x| x.as_bytes()).ok_or("missing i")?;
        if u.len() != 8 || i.len() != 8 {
            return Err("invalid u/i length".into());
        }
        let content = v.get("c").and_then(|x| x.as_bytes()).ok_or("missing c")?.to_vec();
        if content.len() > MAX_MESSAGE_SIZE {
            return Err(format!("content exceeds MAX_MESSAGE_SIZE ({})", MAX_MESSAGE_SIZE));
        }
        let signature = v.get("s").and_then(|x| x.as_bytes()).ok_or("missing s")?.to_vec();
        let age_secs = v.get("a").and_then(|x| x.as_int()).unwrap_or(0).max(0);
        let pub_key = v.get("p").and_then(|x| x.as_bytes()).and_then(|b| {
            if b.len() == 49 {
                let mut pk = [0u8; 49];
                pk.copy_from_slice(b);
                Some(pk)
            } else {
                None
            }
        });
        let contact = v.get("k").and_then(decode_contact_map);
        let mut node_uid = [0u8; 8];
        let mut msg_id = [0u8; 8];
        node_uid.copy_from_slice(u);
        msg_id.copy_from_slice(i);
        Ok(Self {
            node_uid,
            msg_id,
            content,
            signature,
            age_secs,
            pub_key,
            contact,
            contact_version: v.get("k").and_then(|k| k.get("v")).and_then(|x| x.as_int())
                .and_then(|v| u8::try_from(v).ok()).unwrap_or(0),
            created_at: now_secs() - age_secs,
        })
    }

    /// Decodes the `BuddyPluginBeta` application payload inside `"c"`.
    pub fn decode_payload(&self) -> Option<(String, String, Option<i64>, Option<i64>)> {
        let v = bencode::decode(&self.content).ok()?;
        let msg = v.get("msg")?.as_str()?.to_string();
        let nick = v.get("nick").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let seq = v.get("seq").and_then(|x| x.as_int());
        let origin = v.get("f").and_then(|f| f.get("o")).and_then(|o| o.as_int());
        Some((nick, msg, seq, origin))
    }
}

pub fn encode_contact_map(addr: SocketAddr, version: i64) -> Value {
    let ip_bytes = match addr.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    Value::Dict(bencode::dict_from_pairs(vec![
        ("v", Value::Int(version)),
        ("p", Value::Int(addr.port() as i64)),
        ("a", Value::Bytes(ip_bytes)),
    ]))
}

pub fn decode_contact_map(v: &Value) -> Option<SocketAddr> {
    let port = v.get("p")?.as_int()? as u16;
    let a = v.get("a")?.as_bytes()?;
    let ip = match a.len() {
        4 => IpAddr::V4(std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3])),
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(a);
            IpAddr::V6(std::net::Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

pub fn encode_buddy_payload(
    nick: &str,
    msg: &str,
    seq: Option<i64>,
    prev_id: Option<&[u8]>,
    origin: i64,
    tz_offset_secs: Option<i64>,
) -> Vec<u8> {
    let mut pairs = vec![
        ("msg", Value::str(msg)),
        ("nick", Value::str(nick)),
        (
            "f",
            Value::Dict(bencode::dict_from_pairs(vec![
                ("s", Value::Int(0)),
                ("o", Value::Int(origin)),
                ("f", Value::Int(0)),
                ("t", Value::Int(0)),
            ])),
        ),
    ];
    if let Some(s) = seq {
        pairs.push(("seq", Value::Int(s)));
    }
    if let Some(p) = prev_id {
        pairs.push(("pre", Value::Bytes(p.to_vec())));
    }
    if let Some(zo) = tz_offset_secs {
        pairs.push(("zo", Value::Int(zo)));
    }
    bencode::encode(&Value::Dict(bencode::dict_from_pairs(pairs)))
}

#[derive(Clone, Debug)]
pub struct PeekReply {
    pub total_nodes: i64,
    pub live_nodes: i64,
    pub estimated_nodes: i64,
    pub msg_count: i64,
}

#[derive(Clone)]
pub struct MsgSyncChannel {
    pub user_key: Vec<u8>,
    pub keys: ChannelKeys,
    pub node: AzDhtNode,
    pub node_uid: [u8; 8],
    pub keypair: Arc<EcKeyPair>,
    messages: Arc<Mutex<Vec<ChatMessage>>>,
    seen_ids: Arc<Mutex<HashSet<[u8; 8]>>>,
    peers: Arc<Mutex<HashMap<[u8; 8], SocketAddr>>>,
    posting: Arc<Mutex<()>>,
}

impl MsgSyncChannel {
    pub fn new(node: AzDhtNode, user_key: &str) -> Self {
        let user_bytes = user_key.as_bytes().to_vec();
        let keys = derive_channel_keys(&user_bytes);
        let uid_vec = random_bytes(8);
        let mut node_uid = [0u8; 8];
        node_uid.copy_from_slice(&uid_vec);

        let chan = Self {
            user_key: user_bytes,
            keys,
            node,
            node_uid,
            keypair: Arc::new(EcKeyPair::generate()),
            messages: Arc::new(Mutex::new(Vec::new())),
            seen_ids: Arc::new(Mutex::new(HashSet::new())),
            peers: Arc::new(Mutex::new(HashMap::new())),
            posting: Arc::new(Mutex::new(())),
        };
        chan.install_handlers();
        chan
    }

    fn install_handlers(&self) {
        let listen_key = self.keys.dht_listen_key;
        let peek_key = self.keys.peek_xfer_key;

        let chan_w = self.clone();
        self.node.register_write_handler(
            &listen_key,
            Arc::new(move |src, _key, payload| chan_w.handle_sync_call(src, payload)),
        );

        let chan_r = self.clone();
        self.node.register_read_handler(
            &peek_key,
            Arc::new(move |_src, _key| chan_r.handle_peek_read()),
        );
    }

    fn handle_peek_read(&self) -> Option<Vec<u8>> {
        let msg_count = self.messages.lock().unwrap().len() as i64;
        let peer_count = self.peers.lock().unwrap().len() as i64 + 1;
        let reply = Value::Dict(bencode::dict_from_pairs(vec![
            ("t", Value::Int(peer_count)),
            ("l", Value::Int(peer_count)),
            ("e", Value::Int(peer_count)),
            ("m", Value::Int(msg_count)),
        ]));
        let plain = bencode::encode(&reply);
        aes_cbc_encrypt(&self.keys.general_secret, &plain).ok()
    }

    fn handle_sync_call(&self, src: SocketAddr, enc_payload: &[u8]) -> Option<Vec<u8>> {
        let plain = aes_cbc_decrypt(&self.keys.general_secret, enc_payload).ok()?;
        let req = bencode::decode(&plain).ok()?;
        let req_type = req.get("t")?.as_int()?;
        if req_type != RT_SYNC_REQUEST {
            return None;
        }
        let sender_uid_bytes = req.get("u")?.as_bytes()?;
        if sender_uid_bytes.len() == 8 {
            let mut suid = [0u8; 8];
            suid.copy_from_slice(sender_uid_bytes);
            if suid == self.node_uid {
                let loop_reply = Value::Dict(bencode::dict_from_pairs(vec![
                    ("t", Value::Int(RT_SYNC_REPLY)),
                    ("s", Value::Int(STATUS_LOOPBACK)),
                    ("m", Value::List(Vec::new())),
                ]));
                return aes_cbc_encrypt(&self.keys.general_secret, &bencode::encode(&loop_reply)).ok();
            }
            self.peers.lock().unwrap().insert(suid, src);
        }

        let bloom = req
            .get("b")
            .and_then(|b| BloomFilterAddOnly::from_bencode_value(b).ok());
        let salt = req.get("r").and_then(|r| r.as_bytes()).unwrap_or(&[]);

        let msgs_snapshot = self.messages.lock().unwrap().clone();
        let mut missing: Vec<Value> = Vec::new();
        let local = |m: &&ChatMessage| m.node_uid == self.node_uid && m.pub_key == Some(self.keypair.pub_bytes());
        let mut remaining = MAX_MESSAGE_REPLY_SIZE;
        let mut omitted = 0;
        let addr = self.node.self_contact().addr;
        for m in msgs_snapshot.iter().rev().filter(local)
            .chain(msgs_snapshot.iter().filter(|m| !local(m))) {
            let known = if let Some(ref bf) = bloom {
                bf.contains(&m.bloom_key(salt))
            } else {
                false
            };
            if !known {
                if m.content.len() > remaining { omitted += 1; continue; }
                remaining -= m.content.len();
                missing.push(if local(&m) {
                    m.encode_with_contact(Some(addr), self.node.proto as i64)
                } else { m.to_bencode() });
            }
        }

        let mut pairs = vec![
            ("t", Value::Int(RT_SYNC_REPLY)),
            ("s", Value::Int(STATUS_OK)),
            ("m", Value::List(Vec::new())),
        ];
        if omitted > 0 { pairs.push(("x", Value::Int(omitted))); }
        if !missing.is_empty() {
            let inner = bencode::encode(&Value::Dict(bencode::dict_from_pairs(vec![
                ("m", Value::List(missing.clone())),
            ])));
            if let Ok(gz) = gzip_compress(&inner) {
                if gz.len() + 16 < inner.len() {
                    pairs.push(("z", Value::Bytes(gz)));
                } else {
                    pairs[2] = ("m", Value::List(missing));
                }
            } else {
                pairs[2] = ("m", Value::List(missing));
            }
        }
        let reply = Value::Dict(bencode::dict_from_pairs(pairs));
        let encoded = bencode::encode(&reply);
        aes_cbc_encrypt(&self.keys.general_secret, &encoded).ok()
    }

    pub fn discover_peers(&self, bootstrap: &[SocketAddr], timeout: Duration) -> Vec<SocketAddr> {
        self.node.get_values(&sha1(&self.keys.dht_listen_key), 32, bootstrap, timeout)
            .into_iter().map(|v| v.originator.addr).collect()
    }

    /// Registers this node in the DHT under `dht_listen_key`.
    pub fn register_dht(&self, bootstrap: &[SocketAddr], timeout: Duration) -> Result<usize, String> {
        let val = bencode::encode(&Value::Dict(bencode::dict_from_pairs(vec![
            ("u", Value::Bytes(self.node_uid.to_vec())),
        ])));
        self.node.store_value(&sha1(&self.keys.dht_listen_key), &val, FLAG_SINGLE_VALUE, bootstrap, timeout)
    }

    /// Posts a signed `BuddyPluginBeta` chat message to the local channel store.
    pub fn post_message(&self, nick: &str, text: &str, origin: i64) -> Result<ChatMessage, String> {
        let _posting = self.posting.lock().unwrap();
        let (prev, seq) = conversation::next_link(&self.messages());
        let content = encode_buddy_payload(nick, text, seq, prev.as_deref(), origin, Some(0));
        if content.len() > MAX_MESSAGE_SIZE {
            return Err(format!("encoded chat payload {} exceeds {} bytes", content.len(), MAX_MESSAGE_SIZE));
        }
        let mid_vec = random_bytes(8);
        let mut msg_id = [0u8; 8];
        msg_id.copy_from_slice(&mid_vec);
        let mut msg = ChatMessage {
            node_uid: self.node_uid,
            msg_id,
            content,
            signature: Vec::new(),
            age_secs: 0,
            pub_key: Some(self.keypair.pub_bytes()),
            contact: Some(self.node.self_contact().addr),
            contact_version: self.node.proto,
            created_at: now_secs(),
        };
        msg.signature = self.keypair.sign_sha1_der(&msg.signable_bytes());
        self.insert_message(msg.clone());
        Ok(msg)
    }

    pub fn insert_message(&self, msg: ChatMessage) -> bool {
        let mut seen = self.seen_ids.lock().unwrap();
        if !seen.insert(msg.msg_id) {
            return false;
        }
        drop(seen);
        let mut msgs = self.messages.lock().unwrap();
        msgs.push(msg);
        if msgs.len() > MAX_MESSAGES {
            let excess = msgs.len() - MAX_MESSAGES;
            msgs.drain(0..excess);
        }
        true
    }

    pub fn messages(&self) -> Vec<ChatMessage> {
        let snapshot = self.messages.lock().unwrap().clone();
        conversation::order(snapshot)
    }

    /// Sends a Peek RPC to `peer` on `peek_xfer_key`.
    pub fn peek(&self, peer: SocketAddr, timeout: Duration) -> Result<PeekReply, String> {
        let enc = self.node.data_read(peer, &self.keys.peek_xfer_key, &self.keys.peek_xfer_key, timeout)?;
        let plain = aes_cbc_decrypt(&self.keys.general_secret, &enc)?;
        let v = bencode::decode(&plain)?;
        Ok(PeekReply {
            total_nodes: v.get("t").and_then(|x| x.as_int()).unwrap_or(0),
            live_nodes: v.get("l").and_then(|x| x.as_int()).unwrap_or(0),
            estimated_nodes: v.get("e").and_then(|x| x.as_int()).unwrap_or(0),
            msg_count: v.get("m").and_then(|x| x.as_int()).unwrap_or(0),
        })
    }

    /// Synchronizes messages with `peer` via `RT_SYNC_REQUEST` / `RT_SYNC_REPLY` (supports gzip `"z"`).
    pub fn sync_with_peer(&self, peer: SocketAddr, timeout: Duration) -> Result<usize, String> {
        let salt = random_bytes(8);
        let req_id = random_bytes(6);
        let mut bf = BloomFilterAddOnly::new(513);
        let existing_count;
        {
            let msgs = self.messages.lock().unwrap();
            existing_count = msgs.len();
            for m in msgs.iter() {
                bf.add(&m.bloom_key(&salt));
            }
        }
        let req = Value::Dict(bencode::dict_from_pairs(vec![
            ("v", Value::Int(MSGSYNC_VERSION)),
            ("t", Value::Int(RT_SYNC_REQUEST)),
            ("u", Value::Bytes(self.node_uid.to_vec())),
            ("q", Value::Bytes(req_id)),
            ("b", bf.to_bencode_value()),
            ("r", Value::Bytes(salt)),
            ("m", Value::Int(existing_count as i64)),
            ("p", Value::Int(0)),
        ]));
        let enc_req = aes_cbc_encrypt(&self.keys.general_secret, &bencode::encode(&req))?;
        let enc_reply = self.node.data_call(peer, &self.keys.dht_listen_key, &random_bytes(20), &enc_req, timeout)?;
        let plain_reply = aes_cbc_decrypt(&self.keys.general_secret, &enc_reply)?;
        let reply = bencode::decode(&plain_reply)?;
        let status = reply.get("s").and_then(|x| x.as_int()).unwrap_or(0);
        if status == STATUS_LOOPBACK {
            return Ok(0);
        }

        let mut incoming_list: Vec<Value> = Vec::new();
        if let Some(z) = reply.get("z").and_then(|x| x.as_bytes()) {
            let decomp = gzip_decompress(z)?;
            let inner = bencode::decode(&decomp)?;
            if let Some(list) = inner.get("m").and_then(|x| x.as_list()) {
                incoming_list.extend(list.iter().cloned());
            }
        }
        if let Some(list) = reply.get("m").and_then(|x| x.as_list()) {
            incoming_list.extend(list.iter().cloned());
        }

        let mut added = 0usize;
        let mut authors: HashMap<_, _> = self.messages.lock().unwrap().iter()
            .filter_map(|m| m.pub_key.map(|pk| (m.node_uid, pk))).collect();
        for item in &incoming_list {
            if let Ok(mut msg) = ChatMessage::from_bencode(item) {
                if msg.pub_key.is_none() {
                    msg.pub_key = authors.get(&msg.node_uid).copied();
                }
                if !msg.verify_signature() { continue; }
                if let Some(pk) = msg.pub_key { authors.insert(msg.node_uid, pk); }
                if self.insert_message(msg) {
                    added += 1;
                }
            }
        }
        Ok(added)
    }
}
