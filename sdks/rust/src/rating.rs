use std::net::SocketAddr;
use std::time::Duration;

use crate::azdht::FLAG_ANON;
use crate::bencode::{self, Value};
use crate::ddb::DdbClient;

pub const MAX_SCORE: i64 = 5;
pub const MAX_RATING_VALUE_BYTES: usize = 509;
pub const RATING_SUFFIX: &[u8] = b".rating";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingEntry {
    pub score: i64,
    pub nick: String,
    pub comment: String,
}

#[derive(Clone, Debug)]
pub struct RatingAggregate {
    pub count: usize,
    pub mean_truncated_1dp: f64,
    pub entries: Vec<RatingEntry>,
}

/// Derives the 27-byte raw DDB key: `infohash[0..20] || ".rating"`.
pub fn rating_raw_key(infohash: &[u8; 20]) -> [u8; 27] {
    let mut k = [0u8; 27];
    k[..20].copy_from_slice(infohash);
    k[20..27].copy_from_slice(RATING_SUFFIX);
    k
}

pub fn encode_rating(score: i64, nick: &str, comment: &str) -> Result<Vec<u8>, String> {
    if !(1..=MAX_SCORE).contains(&score) {
        return Err(format!("rating score must be in 1..={}, got {}", MAX_SCORE, score));
    }
    let effective_nick = if comment.is_empty() { "" } else { nick };
    let val = Value::Dict(bencode::dict_from_pairs(vec![
        ("s", Value::Int(score)),
        ("n", Value::str(effective_nick)),
        ("c", Value::str(comment)),
    ]));
    let encoded = bencode::encode(&val);
    if encoded.len() > MAX_RATING_VALUE_BYTES {
        return Err(format!("rating payload {} bytes exceeds {} byte limit", encoded.len(), MAX_RATING_VALUE_BYTES));
    }
    Ok(encoded)
}

pub fn decode_rating(bytes: &[u8]) -> Result<RatingEntry, String> {
    let v = bencode::decode(bytes)?;
    let score = v.get("s").and_then(|x| x.as_int()).ok_or("missing score 's'")?;
    if !(1..=MAX_SCORE).contains(&score) {
        return Err(format!("invalid score {}", score));
    }
    let nick_raw = v.get("n").and_then(|x| x.as_str()).unwrap_or("");
    let nick = if nick_raw.is_empty() { "Anonymous".to_string() } else { nick_raw.to_string() };
    let comment = v.get("c").and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok(RatingEntry { score, nick, comment })
}

pub fn aggregate_ratings(entries: Vec<RatingEntry>) -> RatingAggregate {
    let valid: Vec<RatingEntry> = entries
        .into_iter()
        .filter(|e| e.score >= 1 && e.score <= MAX_SCORE)
        .collect();
    if valid.is_empty() {
        return RatingAggregate { count: 0, mean_truncated_1dp: 0.0, entries: Vec::new() };
    }
    let sum: i64 = valid.iter().map(|e| e.score).sum();
    let mean = (sum as f64) / (valid.len() as f64);
    // Truncate (do NOT round) to 1 decimal place per bep_biglybt_ratings_comments.rst
    let truncated = (mean * 10.0).trunc() / 10.0;
    RatingAggregate { count: valid.len(), mean_truncated_1dp: truncated, entries: valid }
}

pub fn publish_rating(
    ddb: &DdbClient,
    infohash: &[u8; 20],
    score: i64,
    nick: &str,
    comment: &str,
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> Result<usize, String> {
    let key = rating_raw_key(infohash);
    let payload = encode_rating(score, nick, comment)?;
    ddb.put(&key, &payload, FLAG_ANON, bootstrap, timeout)
}

pub fn fetch_ratings(
    ddb: &DdbClient,
    infohash: &[u8; 20],
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> RatingAggregate {
    let key = rating_raw_key(infohash);
    let vals = ddb.get(&key, 32, bootstrap, timeout);
    let mut entries = Vec::new();
    for tv in vals {
        if let Ok(entry) = decode_rating(&tv.value) {
            entries.push(entry);
        }
    }
    aggregate_ratings(entries)
}
