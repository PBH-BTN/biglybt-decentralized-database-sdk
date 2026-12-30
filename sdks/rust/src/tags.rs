use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use crate::azdht::FLAG_ANON;
use crate::bencode::{self, Value};
use crate::crypto::{random_i32, to_hex_upper};
use crate::ddb::DdbClient;

pub const MAX_TITLE_LENGTH: usize = 80;
pub const MAX_TAG_LENGTH: usize = 20;
pub const MAX_TAGS_TOTAL_LENGTH: usize = 64;
pub const MAX_SWARM_TAGS: usize = 16;

pub const NET_PUBLIC: i64 = 0x01;
pub const NET_I2P: i64 = 0x02;
pub const NET_TOR: i64 = 0x04;

/// Builds the 53-byte RCM association DHT raw key: `"az:rcm:assoc:" || UPPER_HEX(infohash)`.
pub fn tag_raw_key(infohash: &[u8; 20]) -> Vec<u8> {
    format!("az:rcm:assoc:{}", to_hex_upper(infohash)).into_bytes()
}

pub fn truncate_tag(tag: &str) -> String {
    let mut s: String = tag.to_lowercase().chars().take(MAX_TAG_LENGTH).collect();
    while s.len() > MAX_TAG_LENGTH {
        s.pop();
    }
    s
}

pub fn is_synthetic_tag(tag: &str) -> bool {
    tag.len() >= 2 && tag.starts_with('_') && tag.ends_with('_')
}

/// Encodes tags into compact binary length-prefixed format: `(u8(len) || utf8_bytes)* <= 64B`.
pub fn encode_tag_blob(tags: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_TAGS_TOTAL_LENGTH);
    for t in tags {
        let trunc = truncate_tag(t);
        let b = trunc.as_bytes();
        if b.is_empty() {
            continue;
        }
        let rem = MAX_TAGS_TOTAL_LENGTH.saturating_sub(out.len());
        if rem < b.len() + 1 {
            break;
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out
}

/// Decodes binary tag blob; aborts cleanly if any `tag_len > MAX_TAG_LENGTH (20)`.
pub fn decode_tag_blob(blob: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < blob.len() {
        let tag_len = blob[pos] as usize;
        pos += 1;
        if tag_len > MAX_TAG_LENGTH || pos + tag_len > blob.len() {
            break;
        }
        if let Ok(s) = std::str::from_utf8(&blob[pos..pos + tag_len]) {
            out.push(s.to_string());
        }
        pos += tag_len;
    }
    out
}

#[derive(Clone, Debug)]
pub struct AssocRecord {
    pub title: String,
    pub rand: i64,
    pub target_hash: Option<[u8; 20]>,
    pub source_tags: Vec<String>,
    pub target_tags: Vec<String>,
    pub net_mask: i64,
}

impl AssocRecord {
    pub fn encode(&self) -> Vec<u8> {
        let title: String = self.title.chars().take(MAX_TITLE_LENGTH).collect();
        let mut pairs = vec![
            ("d", Value::str(&title)),
            ("r", Value::Int(self.rand.abs() % 1000)),
        ];
        if let Some(h) = self.target_hash {
            pairs.push(("h", Value::Bytes(h.to_vec())));
        }
        let m_blob = encode_tag_blob(&self.source_tags);
        if !m_blob.is_empty() {
            pairs.push(("m", Value::Bytes(m_blob)));
            pairs.push(("b", Value::Int((self.rand.abs() % 1000) % 100)));
        }
        let g_blob = encode_tag_blob(&self.target_tags);
        if !g_blob.is_empty() {
            pairs.push(("g", Value::Bytes(g_blob)));
        }
        if self.net_mask != NET_PUBLIC {
            pairs.push(("o", Value::Int(self.net_mask & 0xff)));
        }
        bencode::encode(&Value::Dict(bencode::dict_from_pairs(pairs)))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let v = bencode::decode(bytes)?;
        let title = v.get("d").and_then(|x| x.as_str()).ok_or("missing d")?.to_string();
        let rand = v.get("r").and_then(|x| x.as_int()).ok_or("missing r")?;
        let target_hash = v.get("h").and_then(|x| x.as_bytes()).and_then(|b| {
            if b.len() == 20 {
                let mut h = [0u8; 20];
                h.copy_from_slice(b);
                Some(h)
            } else {
                None
            }
        });
        let source_tags = v
            .get("m")
            .and_then(|x| x.as_bytes())
            .map(decode_tag_blob)
            .unwrap_or_default();
        let target_tags = v
            .get("g")
            .and_then(|x| x.as_bytes())
            .map(decode_tag_blob)
            .unwrap_or_default();
        let net_mask = v.get("o").and_then(|x| x.as_int()).unwrap_or(NET_PUBLIC);
        Ok(Self {
            title,
            rand,
            target_hash,
            source_tags,
            target_tags,
            net_mask,
        })
    }

    /// Returns deduplication key `title + " % " + rand`.
    pub fn dedup_key(&self) -> String {
        format!("{} % {}", self.title, self.rand)
    }
}

pub fn publish_tags(
    ddb: &DdbClient,
    infohash: &[u8; 20],
    title: &str,
    tags: &[String],
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> Result<usize, String> {
    let key = tag_raw_key(infohash);
    let rec = AssocRecord {
        title: title.to_string(),
        rand: (random_i32().abs() % 1000) as i64,
        target_hash: Some(*infohash),
        source_tags: tags.to_vec(),
        target_tags: Vec::new(),
        net_mask: NET_PUBLIC,
    };
    let payload = rec.encode();
    ddb.put(&key, &payload, FLAG_ANON, bootstrap, timeout)
}

/// Fetches RCM association records and merges non-synthetic tags (capped at 16).
pub fn fetch_tags(
    ddb: &DdbClient,
    infohash: &[u8; 20],
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> (Vec<AssocRecord>, Vec<String>) {
    let key = tag_raw_key(infohash);
    let vals = ddb.get(&key, 30, bootstrap, timeout);
    let mut records = Vec::new();
    let mut seen_rec = HashSet::new();
    let mut seen_tags = HashSet::new();
    let mut merged_tags = Vec::new();
    for tv in vals {
        if let Ok(rec) = AssocRecord::decode(&tv.value) {
            if seen_rec.insert(rec.dedup_key()) {
                for t in rec.source_tags.iter().chain(rec.target_tags.iter()) {
                    if !is_synthetic_tag(t) && seen_tags.insert(t.clone()) && merged_tags.len() < MAX_SWARM_TAGS {
                        merged_tags.push(t.clone());
                    }
                }
                records.push(rec);
            }
        }
    }
    (records, merged_tags)
}
