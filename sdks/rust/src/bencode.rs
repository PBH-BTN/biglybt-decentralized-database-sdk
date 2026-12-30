use std::collections::BTreeMap;
use std::fmt;

/// Canonical Bencode value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

impl Value {
    pub fn str(s: &str) -> Self {
        Value::Bytes(s.as_bytes().to_vec())
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(l) => Some(l.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_dict().and_then(|d| d.get(key.as_bytes()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bencode decode error: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

impl From<DecodeError> for String {
    fn from(e: DecodeError) -> Self {
        e.to_string()
    }
}

/// Canonical Bencode encoder. `BTreeMap<Vec<u8>, Value>` ensures raw unsigned
/// lexicographical key ordering as required by the Bencode specification.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(map) => {
            out.push(b'd');
            for (k, val) in map {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                encode_into(val, out);
            }
            out.push(b'e');
        }
    }
}

/// Decodes a single Bencode value, rejecting trailing bytes.
pub fn decode(input: &[u8]) -> Result<Value, DecodeError> {
    let (val, rest) = decode_prefix(input)?;
    if !rest.is_empty() {
        return Err(DecodeError(format!("{} trailing byte(s)", rest.len())));
    }
    Ok(val)
}

/// Decodes a Bencode value from the front of `input`, returning `(value, remainder)`.
pub fn decode_prefix(input: &[u8]) -> Result<(Value, &[u8]), DecodeError> {
    let first = *input
        .first()
        .ok_or_else(|| DecodeError("unexpected EOF".into()))?;
    match first {
        b'i' => {
            let end = input[1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| DecodeError("unterminated integer".into()))?
                + 1;
            let num_bytes = &input[1..end];
            if num_bytes.is_empty() {
                return Err(DecodeError("empty integer".into()));
            }
            let s = std::str::from_utf8(num_bytes)
                .map_err(|_| DecodeError("non-utf8 integer".into()))?;
            let n: i64 = s
                .parse()
                .map_err(|e| DecodeError(format!("invalid integer '{}': {}", s, e)))?;
            Ok((Value::Int(n), &input[end + 1..]))
        }
        b'l' => {
            let mut rest = &input[1..];
            let mut items = Vec::new();
            loop {
                if rest.is_empty() {
                    return Err(DecodeError("unterminated list".into()));
                }
                if rest[0] == b'e' {
                    return Ok((Value::List(items), &rest[1..]));
                }
                let (v, next) = decode_prefix(rest)?;
                items.push(v);
                rest = next;
            }
        }
        b'd' => {
            let mut rest = &input[1..];
            let mut map = BTreeMap::new();
            loop {
                if rest.is_empty() {
                    return Err(DecodeError("unterminated dict".into()));
                }
                if rest[0] == b'e' {
                    return Ok((Value::Dict(map), &rest[1..]));
                }
                let (k_val, next) = decode_prefix(rest)?;
                let k = match k_val {
                    Value::Bytes(b) => b,
                    _ => return Err(DecodeError("dict key must be byte string".into())),
                };
                let (v, next2) = decode_prefix(next)?;
                map.insert(k, v);
                rest = next2;
            }
        }
        b'0'..=b'9' => {
            let colon = input
                .iter()
                .position(|&b| b == b':')
                .ok_or_else(|| DecodeError("missing ':' in byte string".into()))?;
            let len_str = std::str::from_utf8(&input[..colon])
                .map_err(|_| DecodeError("invalid byte string length".into()))?;
            let len: usize = len_str
                .parse()
                .map_err(|_| DecodeError(format!("invalid length '{}'", len_str)))?;
            let start = colon + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| DecodeError("byte string length overflow".into()))?;
            if end > input.len() {
                return Err(DecodeError("truncated byte string".into()));
            }
            Ok((Value::Bytes(input[start..end].to_vec()), &input[end..]))
        }
        other => Err(DecodeError(format!("unexpected byte 0x{:02x}", other))),
    }
}

pub fn dict_from_pairs(pairs: Vec<(&str, Value)>) -> BTreeMap<Vec<u8>, Value> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.as_bytes().to_vec(), v);
    }
    map
}
