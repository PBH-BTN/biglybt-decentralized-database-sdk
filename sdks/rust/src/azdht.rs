use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto::{self, md5, now_ms, random_bytes, random_i32, random_u64, sha1};

// ============================================================================
// Constants (bep_biglybt_ddb.rst)
// ============================================================================

pub const MAX_PACKET_SIZE: usize = 8192;
pub const PACKET_MAX_BYTES: usize = 1400;
pub const MAX_VALUE_SIZE: usize = 512;
pub const MAX_DATA_SIZE: usize = 1317;
pub const SEED_PORT: u16 = 6881;
pub const SEED_HOST_V4: &str = "dht.biglybt.com";
pub const SEED_HOST_V6: &str = "dht6.biglybt.com";

pub const NW_AZ_MAIN: i32 = 0;
pub const NW_AZ_CVS: i32 = 1;
pub const NW_AZ_MAIN_V6: i32 = 3;
pub const NW_BIGLYBT_MAIN: i32 = 4;

pub const PROTO_AZ_MAIN: u8 = 54;
pub const PROTO_BIGLYBT: u8 = 55;
pub const PROTO_MIN: u8 = 51;

pub const VENDOR_ID_AELITIS: u8 = 0x00;
pub const CT_UDP: u8 = 1;

pub const GF_NONE: u8 = 0x00;
pub const GF_DHT_SLEEPING: u8 = 0x01;
pub const DEFAULT_FLAGS2: u8 = 0xFF;

// Action IDs (1024..1039) — note ACT_REPLY_STATS (1033) < ACT_REQUEST_STATS (1034)!
pub const ACT_REQUEST_PING: i32 = 1024;
pub const ACT_REPLY_PING: i32 = 1025;
pub const ACT_REQUEST_STORE: i32 = 1026;
pub const ACT_REPLY_STORE: i32 = 1027;
pub const ACT_REQUEST_FIND_NODE: i32 = 1028;
pub const ACT_REPLY_FIND_NODE: i32 = 1029;
pub const ACT_REQUEST_FIND_VALUE: i32 = 1030;
pub const ACT_REPLY_FIND_VALUE: i32 = 1031;
pub const ACT_REPLY_ERROR: i32 = 1032;
pub const ACT_REPLY_STATS: i32 = 1033;
pub const ACT_REQUEST_STATS: i32 = 1034;
pub const ACT_DATA: i32 = 1035;
pub const ACT_REQUEST_KEY_BLOCK: i32 = 1036;
pub const ACT_REPLY_KEY_BLOCK: i32 = 1037;
pub const ACT_REQUEST_QUERY_STORE: i32 = 1038;
pub const ACT_REPLY_QUERY_STORE: i32 = 1039;

// ACT_DATA packet types
pub const PT_READ_REQUEST: u8 = 0x00;
pub const PT_READ_REPLY: u8 = 0x01;
pub const PT_WRITE_REQUEST: u8 = 0x02;
pub const PT_WRITE_REPLY: u8 = 0x03;

// Error types
pub const ET_UNKNOWN: i32 = 0;
pub const ET_ORIGINATOR_ADDRESS_WRONG: i32 = 1;
pub const ET_KEY_BLOCKED: i32 = 2;

// Diversification types
pub const DT_NONE: u8 = 1;
pub const DT_FREQUENCY: u8 = 2;
pub const DT_SIZE: u8 = 3;

// Node status
pub const NODE_STATUS_UNKNOWN: i32 = -1;
pub const NODE_STATUS_ROUTABLE: i32 = 1;

// DHT Value flags (low byte sent on wire)
pub const FLAG_SINGLE_VALUE: u16 = 0x0000;
pub const FLAG_DOWNLOADING: u16 = 0x0001;
pub const FLAG_SEEDING: u16 = 0x0002;
pub const FLAG_MULTI_VALUE: u16 = 0x0004;
pub const FLAG_STATS: u16 = 0x0008;
pub const FLAG_ANON: u16 = 0x0010;
pub const FLAG_PRECIOUS: u16 = 0x0020;
pub const FLAG_BRIDGED: u16 = 0x0040;

pub const K_DEFAULT: usize = 20;

pub fn default_proto_for_network(network: i32) -> u8 {
    if network == NW_BIGLYBT_MAIN {
        PROTO_BIGLYBT
    } else {
        PROTO_AZ_MAIN
    }
}

// ============================================================================
// Node ID & Anti-Spoof Token
// ============================================================================

pub fn compute_node_id(ip: IpAddr, port: u16, proto: u8) -> [u8; 20] {
    let key = match ip {
        IpAddr::V4(v4) if proto >= 50 => {
            let b = v4.octets();
            let k2: u64 = 2500;
            let k3: u64 = 50;
            let k4: u64 = 5;
            let mut r = (port as u64) % k4;
            r = (((b[3] as u64) << 8) | r) % k3;
            r = (((b[2] as u64) << 16) | r) % k2;
            r = ((b[1] as u64) << 24) | r;
            r = ((b[0] as u64) << 32) | r;
            r.to_string()
        }
        IpAddr::V6(_) if proto >= 33 => format!("{}:{}", ip, port % 8),
        _ if proto >= 33 => format!("{}:{}", ip, port % 8),
        _ if proto >= 32 => format!("{}:{}", ip, port % 1999),
        _ => format!("{}:{}", ip, port),
    };
    sha1(key.as_bytes())
}

pub fn compute_ipv6_seed_hack_node_id() -> [u8; 20] {
    sha1(b"IPv6SeedHack")
}

pub fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut d = [0u8; 20];
    for i in 0..20 {
        d[i] = a[i] ^ b[i];
    }
    d
}

pub fn compute_random_id(spoof_key: &[u8; 16], ip: IpAddr) -> i32 {
    let mut data_in = *spoof_key;
    match ip {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            for i in 0..4 {
                data_in[i] ^= b[i];
            }
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            for i in 0..16 {
                data_in[i] ^= b[i];
            }
        }
    }
    let digest = md5(&data_in);
    i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

// ============================================================================
// Binary Reader / Writer Helpers
// ============================================================================

pub struct BufWriter {
    pub buf: Vec<u8>,
}

impl BufWriter {
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(128) }
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }
    pub fn write_len(&mut self, len: usize, max_len: usize) {
        if max_len < 256 {
            self.u8(len as u8);
        } else if max_len < 65536 {
            self.u16(len as u16);
        } else {
            self.i32(len as i32);
        }
    }
    pub fn write_bytes(&mut self, data: &[u8], max_len: usize) {
        self.write_len(data.len(), max_len);
        self.buf.extend_from_slice(data);
    }
    pub fn write_bytes_array(&mut self, items: &[Vec<u8>], max_len: usize) {
        self.write_len(items.len(), max_len);
        for item in items {
            self.write_bytes(item, max_len);
        }
    }
    pub fn write_address(&mut self, addr: SocketAddr) {
        match addr.ip() {
            IpAddr::V4(v4) => {
                self.write_bytes(&v4.octets(), 16);
            }
            IpAddr::V6(v6) => {
                self.write_bytes(&v6.octets(), 16);
            }
        }
        self.u16(addr.port());
    }
    pub fn write_contact(&mut self, c: &DhtContact) {
        self.u8(CT_UDP);
        self.u8(c.protocol_version);
        self.write_address(c.addr);
    }
    pub fn write_contacts(&mut self, contacts: &[DhtContact]) {
        self.write_len(contacts.len(), 65535);
        for c in contacts {
            self.write_contact(c);
        }
    }
    pub fn write_transport_value(&mut self, v: &TransportValue, proto: u8, skew_ms: i64) {
        if proto >= 11 {
            self.i32(v.version);
        } else {
            self.i32(0);
        }
        self.i64(v.creation_time.wrapping_add(skew_ms));
        self.write_bytes(&v.value, MAX_VALUE_SIZE);
        self.write_contact(&v.originator);
        self.u8((v.flags & 0xFF) as u8);
        if proto >= 23 {
            self.u8(v.life_hours);
        }
        if proto >= 24 {
            self.u8(v.replication_control);
        }
    }
    pub fn write_transport_values(&mut self, vals: &[TransportValue], proto: u8, skew_ms: i64) {
        self.write_len(vals.len(), 65535);
        for v in vals {
            self.write_transport_value(v, proto, skew_ms);
        }
    }
    pub fn write_vivaldi_empty(&mut self, proto: u8) {
        if proto >= 15 {
            if proto < 51 {
                self.u8(1);
                self.u8(1); // VIVALDI_V1
                self.u8(16);
                for _ in 0..4 {
                    self.buf.extend_from_slice(&f32::NAN.to_be_bytes());
                }
            } else {
                self.u8(0);
            }
        }
    }
    pub fn write_upload_stats_skipped(&mut self, network: i32, proto: u8) {
        if network == NW_BIGLYBT_MAIN && proto >= 55 {
            self.u8(0xFF);
        }
    }
}

pub struct BufReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    pub fn u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.data.len() {
            return Err("unexpected EOF reading u8".into());
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
    pub fn u16(&mut self) -> Result<u16, String> {
        if self.pos + 2 > self.data.len() {
            return Err("unexpected EOF reading u16".into());
        }
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
    pub fn i16(&mut self) -> Result<i16, String> {
        Ok(self.u16()? as i16)
    }
    pub fn i32(&mut self) -> Result<i32, String> {
        if self.pos + 4 > self.data.len() {
            return Err("unexpected EOF reading i32".into());
        }
        let v = i32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }
    pub fn i64(&mut self) -> Result<i64, String> {
        if self.pos + 8 > self.data.len() {
            return Err("unexpected EOF reading i64".into());
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(i64::from_be_bytes(b))
    }
    pub fn bool(&mut self) -> Result<bool, String> {
        Ok(self.u8()? != 0)
    }
    pub fn read_len(&mut self, max_len: usize) -> Result<usize, String> {
        if max_len < 256 {
            Ok(self.u8()? as usize)
        } else if max_len < 65536 {
            Ok(self.u16()? as usize)
        } else {
            let n = self.i32()?;
            if n < 0 {
                return Err("negative length".into());
            }
            Ok(n as usize)
        }
    }
    pub fn read_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, String> {
        let len = self.read_len(max_len)?;
        if len > max_len || self.pos + len > self.data.len() {
            return Err(format!("invalid byte array len {} (max {}, rem {})", len, max_len, self.remaining()));
        }
        let out = self.data[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }
    pub fn read_bytes_array(&mut self, max_len: usize) -> Result<Vec<Vec<u8>>, String> {
        let count = self.read_len(max_len)?;
        let mut out = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            out.push(self.read_bytes(max_len)?);
        }
        Ok(out)
    }
    pub fn read_address(&mut self) -> Result<SocketAddr, String> {
        let ip_bytes = self.read_bytes(16)?;
        let port = self.u16()?;
        let ip = match ip_bytes.len() {
            4 => IpAddr::V4(Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3])),
            16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&ip_bytes);
                IpAddr::V6(Ipv6Addr::from(b))
            }
            other => return Err(format!("invalid ip byte length {}", other)),
        };
        Ok(SocketAddr::new(ip, port))
    }
    pub fn read_contact(&mut self) -> Result<DhtContact, String> {
        let _ctype = self.u8()?;
        let proto = self.u8()?;
        let addr = self.read_address()?;
        let id = compute_node_id(addr.ip(), addr.port(), proto);
        Ok(DhtContact { id, addr, protocol_version: proto, last_seen: now_ms() })
    }
    pub fn read_contacts(&mut self) -> Result<Vec<DhtContact>, String> {
        let count = self.read_len(65535)?;
        let mut out = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            out.push(self.read_contact()?);
        }
        Ok(out)
    }
    pub fn read_transport_value(&mut self, proto: u8, skew_ms: i64) -> Result<TransportValue, String> {
        let version = self.i32()?;
        let creation_time = self.i64()?.wrapping_add(skew_ms);
        let value = self.read_bytes(MAX_VALUE_SIZE)?;
        let originator = self.read_contact()?;
        let flags = self.u8()? as u16;
        let life_hours = if proto >= 23 { self.u8()? } else { 0 };
        let replication_control = if proto >= 24 { self.u8()? } else { 0xFF };
        Ok(TransportValue {
            version,
            creation_time,
            value,
            originator,
            flags,
            life_hours,
            replication_control,
        })
    }
    pub fn read_transport_values(&mut self, proto: u8, skew_ms: i64) -> Result<Vec<TransportValue>, String> {
        let count = self.read_len(65535)?;
        let mut out = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            out.push(self.read_transport_value(proto, skew_ms)?);
        }
        Ok(out)
    }
    pub fn skip_vivaldi(&mut self, proto: u8) -> Result<(), String> {
        if proto >= 15 {
            let count = self.u8()?;
            for _ in 0..count {
                let _pos_type = self.u8()?;
                let sz = self.u8()? as usize;
                if self.pos + sz > self.data.len() {
                    return Err("truncated vivaldi entry".into());
                }
                self.pos += sz;
            }
        }
        Ok(())
    }
    pub fn skip_alt_contacts(&mut self, proto: u8) -> Result<(), String> {
        if proto >= 52 && self.remaining() > 0 {
            let count = self.read_len(64)?;
            for _ in 0..count {
                let _nt = self.u8()?;
                let _ver = self.u8()?;
                let _age = self.i16()?;
                let _props = self.read_bytes(65535)?;
            }
        }
        Ok(())
    }
    pub fn skip_upload_stats(&mut self, network: i32, proto: u8) -> Result<(), String> {
        if network == NW_BIGLYBT_MAIN && proto >= 55 && self.remaining() > 0 {
            let ver = self.u8()?;
            if ver == 0xFF {
                return Ok(());
            }
            if ver == 2 && self.remaining() >= 8 {
                let _tr = self.i32()?;
                let _ts = self.i32()?;
                for _ in 0..2 {
                    if self.remaining() > 0 {
                        let cnt = self.u8()? as usize;
                        let skip = cnt * 6;
                        if self.remaining() >= skip {
                            self.pos += skip;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Core Types & Headers
// ============================================================================

#[derive(Clone, Debug)]
pub struct DhtContact {
    pub id: [u8; 20],
    pub addr: SocketAddr,
    pub protocol_version: u8,
    pub last_seen: i64,
}

#[derive(Clone, Debug)]
pub struct TransportValue {
    pub version: i32,
    pub creation_time: i64,
    pub value: Vec<u8>,
    pub originator: DhtContact,
    pub flags: u16,
    pub life_hours: u8,
    pub replication_control: u8,
}

#[derive(Clone, Debug)]
pub struct RequestHeader {
    pub connection_id: i64,
    pub action: i32,
    pub transaction_id: i32,
    pub protocol_version: u8,
    pub vendor_id: u8,
    pub network: i32,
    pub originator_version: u8,
    pub originator_address: SocketAddr,
    pub originator_instance_id: i32,
    pub originator_time: i64,
    pub flags: u8,
    pub flags2: u8,
}

impl RequestHeader {
    pub fn write(&self, w: &mut BufWriter) {
        w.i64(self.connection_id);
        w.i32(self.action);
        w.i32(self.transaction_id);
        w.u8(self.protocol_version);
        if self.protocol_version >= 14 {
            w.u8(self.vendor_id);
        }
        if self.protocol_version >= 9 {
            w.i32(self.network);
            w.u8(self.originator_version);
        }
        w.write_address(self.originator_address);
        w.i32(self.originator_instance_id);
        w.i64(self.originator_time);
        if self.protocol_version >= 51 {
            w.u8(self.flags);
        }
        if self.protocol_version >= 53 {
            w.u8(self.flags2);
        }
    }

    pub fn read(r: &mut BufReader) -> Result<Self, String> {
        let connection_id = r.i64()?;
        let action = r.i32()?;
        let transaction_id = r.i32()?;
        let protocol_version = r.u8()?;
        let vendor_id = if protocol_version >= 14 { r.u8()? } else { VENDOR_ID_AELITIS };
        let (network, originator_version) = if protocol_version >= 9 {
            (r.i32()?, r.u8()?)
        } else {
            (NW_AZ_MAIN, protocol_version)
        };
        let originator_address = r.read_address()?;
        let originator_instance_id = r.i32()?;
        let originator_time = r.i64()?;
        let flags = if protocol_version >= 51 { r.u8()? } else { GF_NONE };
        let flags2 = if protocol_version >= 53 { r.u8()? } else { DEFAULT_FLAGS2 };
        Ok(Self {
            connection_id,
            action,
            transaction_id,
            protocol_version,
            vendor_id,
            network,
            originator_version,
            originator_address,
            originator_instance_id,
            originator_time,
            flags,
            flags2,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ReplyHeader {
    pub action: i32,
    pub transaction_id: i32,
    pub connection_id: i64,
    pub protocol_version: u8,
    pub vendor_id: u8,
    pub network: i32,
    pub target_instance_id: i32,
    pub flags: u8,
    pub flags2: u8,
    pub processing_time: u16,
}

impl ReplyHeader {
    pub fn write(&self, w: &mut BufWriter) {
        w.i32(self.action);
        w.i32(self.transaction_id);
        w.i64(self.connection_id);
        w.u8(self.protocol_version);
        if self.protocol_version >= 14 {
            w.u8(self.vendor_id);
        }
        if self.protocol_version >= 9 {
            w.i32(self.network);
        }
        w.i32(self.target_instance_id);
        if self.protocol_version >= 51 {
            w.u8(self.flags);
        }
        if self.protocol_version >= 53 {
            w.u8(self.flags2);
        }
        if self.protocol_version >= 54 {
            w.u16(self.processing_time);
        }
    }

    pub fn read(r: &mut BufReader) -> Result<Self, String> {
        let action = r.i32()?;
        let transaction_id = r.i32()?;
        let connection_id = r.i64()?;
        let protocol_version = r.u8()?;
        let vendor_id = if protocol_version >= 14 { r.u8()? } else { VENDOR_ID_AELITIS };
        let network = if protocol_version >= 9 { r.i32()? } else { NW_AZ_MAIN };
        let target_instance_id = r.i32()?;
        let flags = if protocol_version >= 51 { r.u8()? } else { GF_NONE };
        let flags2 = if protocol_version >= 53 { r.u8()? } else { DEFAULT_FLAGS2 };
        let processing_time = if protocol_version >= 54 { r.u16()? } else { 0 };
        Ok(Self {
            action,
            transaction_id,
            connection_id,
            protocol_version,
            vendor_id,
            network,
            target_instance_id,
            flags,
            flags2,
            processing_time,
        })
    }
}

/// Checks if a raw PRUDP datagram starts with a Request header (MSB of byte 0 == 1)
/// vs a Reply header (action ID 1025..1039 in bytes 0..4).
pub fn is_request_packet(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    let first_i32 = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if (1024..=1039).contains(&first_i32) {
        return false;
    }
    true
}

#[derive(Clone, Debug)]
pub struct DataPacket {
    pub packet_type: u8,
    pub transfer_key: Vec<u8>,
    pub key: Vec<u8>,
    pub start_position: i32,
    pub length: i32,
    pub total_length: i32,
    pub data: Vec<u8>,
}

impl DataPacket {
    pub fn write(&self, w: &mut BufWriter, proto: u8) {
        let key_max = if proto >= 24 { 255 } else { 64 };
        w.u8(self.packet_type);
        w.write_bytes(&self.transfer_key, 64);
        w.write_bytes(&self.key, key_max);
        w.i32(self.start_position);
        w.i32(self.length);
        w.i32(self.total_length);
        w.write_bytes(&self.data, 65535);
    }

    pub fn read(r: &mut BufReader, proto: u8) -> Result<Self, String> {
        let key_max = if proto >= 24 { 255 } else { 64 };
        let packet_type = r.u8()?;
        let transfer_key = r.read_bytes(64)?;
        let key = r.read_bytes(key_max)?;
        let start_position = r.i32()?;
        let length = r.i32()?;
        let total_length = r.i32()?;
        let data = r.read_bytes(65535)?;
        Ok(Self {
            packet_type,
            transfer_key,
            key,
            start_position,
            length,
            total_length,
            data,
        })
    }
}

// ============================================================================
// Local DHT DB & Routing Table
// ============================================================================

pub struct DhtDb {
    entries: BTreeMap<Vec<u8>, Vec<TransportValue>>,
}

impl DhtDb {
    pub fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }

    pub fn store(&mut self, key: &[u8], vals: Vec<TransportValue>) -> u8 {
        let slot = self.entries.entry(key.to_vec()).or_insert_with(Vec::new);
        for v in vals {
            if v.value.len() > MAX_VALUE_SIZE {
                continue;
            }
            // Replace existing entry from same originator if single-value or identical
            if let Some(pos) = slot
                .iter()
                .position(|existing| existing.originator.addr == v.originator.addr && existing.value == v.value)
            {
                slot[pos] = v;
            } else if slot.len() < 255 {
                slot.push(v);
            }
        }
        DT_NONE
    }

    pub fn get(&self, key: &[u8], max_values: usize) -> (u8, Vec<TransportValue>) {
        if let Some(vals) = self.entries.get(key) {
            let cap = if max_values == 0 { vals.len() } else { max_values.min(vals.len()) };
            (DT_NONE, vals[..cap].to_vec())
        } else {
            (DT_NONE, Vec::new())
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

pub struct RoutingTable {
    pub self_id: [u8; 20],
    contacts: Vec<DhtContact>,
}

impl RoutingTable {
    pub fn new(self_id: [u8; 20]) -> Self {
        Self { self_id, contacts: Vec::new() }
    }

    pub fn upsert(&mut self, c: DhtContact) {
        if c.id == self.self_id {
            return;
        }
        if let Some(existing) = self.contacts.iter_mut().find(|x| x.addr == c.addr) {
            existing.last_seen = c.last_seen;
            existing.protocol_version = c.protocol_version;
            existing.id = c.id;
            return;
        }
        if self.contacts.len() < 256 {
            self.contacts.push(c);
        }
    }

    pub fn closest(&self, target: &[u8; 20], count: usize) -> Vec<DhtContact> {
        let mut list = self.contacts.clone();
        list.sort_by_key(|c| xor_distance(&c.id, target));
        list.truncate(count);
        list
    }

    pub fn len(&self) -> usize {
        self.contacts.len()
    }
}

// ============================================================================
// Transfer Handler Registry (for DHTUDPPacketData / ACT_DATA=1035)
// ============================================================================

pub type ReadHandler = Arc<dyn Fn(SocketAddr, &[u8]) -> Option<Vec<u8>> + Send + Sync>;
pub type WriteHandler = Arc<dyn Fn(SocketAddr, &[u8], &[u8]) -> Option<Vec<u8>> + Send + Sync>;

struct TransferHandlers {
    read: HashMap<Vec<u8>, ReadHandler>,
    write: HashMap<Vec<u8>, WriteHandler>,
}

// ============================================================================
// AzDhtNode — Full UDP AzDHT/DDB Node
// ============================================================================

struct Reassembly {
    total_length: usize,
    buf: Vec<u8>,
    received: usize,
}

#[derive(Clone)]
pub struct AzDhtNode {
    socket: Arc<UdpSocket>,
    pub local_addr: SocketAddr,
    advertised: Arc<Mutex<SocketAddr>>,
    pub network: i32,
    pub proto: u8,
    pub instance_id: i32,
    pub self_id: [u8; 20],
    spoof_key: [u8; 16],
    next_tx_id: Arc<AtomicI32>,
    running: Arc<AtomicBool>,
    routing: Arc<Mutex<RoutingTable>>,
    db: Arc<Mutex<DhtDb>>,
    handlers: Arc<Mutex<TransferHandlers>>,
    pending_replies: Arc<Mutex<HashMap<i32, mpsc::Sender<(SocketAddr, Vec<u8>)>>>>,
    pending_data: Arc<Mutex<HashMap<(Vec<u8>, Vec<u8>, SocketAddr), mpsc::Sender<Vec<u8>>>>>,
    reassembly: Arc<Mutex<HashMap<(Vec<u8>, Vec<u8>, SocketAddr), Reassembly>>>,
}

impl AzDhtNode {
    pub fn bind(port: u16, network: i32) -> Result<Self, String> {
        let bind_addr = format!("0.0.0.0:{}", port);
        let socket = UdpSocket::bind(&bind_addr)
            .map_err(|e| format!("UDP bind {} failed: {}", bind_addr, e))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("local_addr failed: {}", e))?;
        let proto = default_proto_for_network(network);
        let self_id = compute_node_id(local_addr.ip(), local_addr.port(), proto);
        let sk_vec = random_bytes(16);
        let mut spoof_key = [0u8; 16];
        spoof_key.copy_from_slice(&sk_vec);

        let node = Self {
            socket: Arc::new(socket),
            local_addr,
            advertised: Arc::new(Mutex::new(local_addr)),
            network,
            proto,
            instance_id: random_i32(),
            self_id,
            spoof_key,
            next_tx_id: Arc::new(AtomicI32::new(random_i32() & 0x0FFF_FFFF)),
            running: Arc::new(AtomicBool::new(true)),
            routing: Arc::new(Mutex::new(RoutingTable::new(self_id))),
            db: Arc::new(Mutex::new(DhtDb::new())),
            handlers: Arc::new(Mutex::new(TransferHandlers {
                read: HashMap::new(),
                write: HashMap::new(),
            })),
            pending_replies: Arc::new(Mutex::new(HashMap::new())),
            pending_data: Arc::new(Mutex::new(HashMap::new())),
            reassembly: Arc::new(Mutex::new(HashMap::new())),
        };
        node.spawn_receiver();
        Ok(node)
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn self_contact(&self) -> DhtContact {
        let addr = *self.advertised.lock().unwrap();
        DhtContact {
            id: compute_node_id(addr.ip(), addr.port(), self.proto),
            addr,
            protocol_version: self.proto,
            last_seen: now_ms(),
        }
    }

    pub fn register_read_handler(&self, transfer_key: &[u8], handler: ReadHandler) {
        self.handlers.lock().unwrap().read.insert(transfer_key.to_vec(), handler);
    }

    pub fn register_write_handler(&self, transfer_key: &[u8], handler: WriteHandler) {
        self.handlers.lock().unwrap().write.insert(transfer_key.to_vec(), handler);
    }

    pub fn db_len(&self) -> usize {
        self.db.lock().unwrap().len()
    }

    pub fn routing_len(&self) -> usize {
        self.routing.lock().unwrap().len()
    }

    pub fn add_contact(&self, addr: SocketAddr) {
        let id = compute_node_id(addr.ip(), addr.port(), self.proto);
        self.routing.lock().unwrap().upsert(DhtContact {
            id,
            addr,
            protocol_version: self.proto,
            last_seen: now_ms(),
        });
    }

    fn new_tx_id(&self) -> i32 {
        let step = ((random_i32().abs() % 999) + 1) as i32;
        self.next_tx_id.fetch_add(step, Ordering::SeqCst)
    }

    fn make_req_header(&self, action: i32, tx_id: i32, proto: u8) -> RequestHeader {
        RequestHeader {
            connection_id: (0x8000_0000_0000_0000u64 | (random_u64() & 0x7FFF_FFFF_FFFF_FFFF)) as i64,
            action,
            transaction_id: tx_id,
            protocol_version: proto,
            vendor_id: VENDOR_ID_AELITIS,
            network: self.network,
            originator_version: self.proto,
            originator_address: *self.advertised.lock().unwrap(),
            originator_instance_id: self.instance_id,
            originator_time: now_ms(),
            flags: GF_NONE,
            flags2: DEFAULT_FLAGS2,
        }
    }

    fn make_reply_header(&self, req: &RequestHeader, action: i32, start: Instant) -> ReplyHeader {
        let elapsed = start.elapsed().as_millis();
        let pt = if elapsed == 0 { 1 } else { elapsed.min(u16::MAX as u128) as u16 };
        ReplyHeader {
            action,
            transaction_id: req.transaction_id,
            connection_id: req.connection_id,
            protocol_version: req.protocol_version,
            vendor_id: VENDOR_ID_AELITIS,
            network: req.network,
            target_instance_id: self.instance_id,
            flags: GF_NONE,
            flags2: DEFAULT_FLAGS2,
            processing_time: pt,
        }
    }

    fn spawn_receiver(&self) {
        let node = self.clone();
        let _ = node.socket.set_read_timeout(Some(Duration::from_millis(200)));
        thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET_SIZE];
            while node.running.load(Ordering::SeqCst) {
                match node.socket.recv_from(&mut buf) {
                    Ok((len, src)) => {
                        let pkt = buf[..len].to_vec();
                        node.handle_packet(src, &pkt);
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        });
    }

    fn handle_packet(&self, src: SocketAddr, data: &[u8]) {
        let start = Instant::now();
        if is_request_packet(data) {
            let mut r = BufReader::new(data);
            let hdr = match RequestHeader::read(&mut r) {
                Ok(h) => h,
                Err(_) => return,
            };
            if hdr.network != self.network {
                return;
            }
            // Add sender to routing table
            let sender_id = compute_node_id(src.ip(), src.port(), hdr.protocol_version);
            self.routing.lock().unwrap().upsert(DhtContact {
                id: sender_id,
                addr: src,
                protocol_version: hdr.protocol_version,
                last_seen: now_ms(),
            });

            match hdr.action {
                ACT_REQUEST_PING => {
                    let mut w = BufWriter::new();
                    self.make_reply_header(&hdr, ACT_REPLY_PING, start).write(&mut w);
                    w.write_vivaldi_empty(hdr.protocol_version);
                    if hdr.protocol_version >= 52 {
                        w.write_len(0, 64); // 0 alt contacts
                    }
                    w.write_upload_stats_skipped(hdr.network, hdr.protocol_version);
                    let _ = self.socket.send_to(&w.buf, src);
                }
                ACT_REQUEST_FIND_NODE => {
                    let target_bytes = match r.read_bytes(64) {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let mut target = [0u8; 20];
                    let n = target_bytes.len().min(20);
                    target[..n].copy_from_slice(&target_bytes[..n]);
                    let closest = self.routing.lock().unwrap().closest(&target, K_DEFAULT);
                    let random_id = compute_random_id(&self.spoof_key, src.ip());
                    let mut w = BufWriter::new();
                    self.make_reply_header(&hdr, ACT_REPLY_FIND_NODE, start).write(&mut w);
                    if hdr.protocol_version >= 7 {
                        w.i32(random_id);
                    }
                    if hdr.protocol_version >= 12 {
                        w.i32(NODE_STATUS_ROUTABLE);
                    }
                    if hdr.protocol_version >= 13 {
                        w.i32(self.routing.lock().unwrap().len().max(1) as i32);
                    }
                    if hdr.protocol_version >= 10 {
                        w.write_vivaldi_empty(hdr.protocol_version);
                    }
                    w.write_contacts(&closest);
                    let _ = self.socket.send_to(&w.buf, src);
                }
                ACT_REQUEST_FIND_VALUE => {
                    let key = match r.read_bytes(64) {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let _flags = r.u8().unwrap_or(0);
                    let max_values = r.u8().unwrap_or(32) as usize;
                    let (div_type, vals) = self.db.lock().unwrap().get(&key, max_values);
                    let mut w = BufWriter::new();
                    self.make_reply_header(&hdr, ACT_REPLY_FIND_VALUE, start).write(&mut w);
                    if hdr.protocol_version >= 6 {
                        w.bool(false); // has_continuation
                    }
                    if !vals.is_empty() {
                        w.bool(true); // is_value
                        if hdr.protocol_version >= 6 {
                            w.u8(div_type);
                        }
                        w.write_transport_values(&vals, hdr.protocol_version, 0);
                    } else {
                        w.bool(false); // contacts mode
                        let mut target = [0u8; 20];
                        let n = key.len().min(20);
                        target[..n].copy_from_slice(&key[..n]);
                        let closest = self.routing.lock().unwrap().closest(&target, K_DEFAULT);
                        w.write_contacts(&closest);
                        if hdr.protocol_version >= 16 {
                            w.write_vivaldi_empty(hdr.protocol_version);
                        }
                    }
                    let _ = self.socket.send_to(&w.buf, src);
                }
                ACT_REQUEST_STORE => {
                    let random_id = if hdr.protocol_version >= 7 {
                        match r.i32() {
                            Ok(v) => v,
                            Err(_) => return,
                        }
                    } else {
                        0
                    };
                    if hdr.protocol_version >= 7 {
                        let expected = compute_random_id(&self.spoof_key, src.ip());
                        if random_id != expected {
                            return;
                        }
                    }
                    let keys = match r.read_bytes_array(255) {
                        Ok(k) => k,
                        Err(_) => return,
                    };
                    let num_sets = match r.read_len(255) {
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    let mut diversify = Vec::with_capacity(keys.len());
                    for i in 0..num_sets {
                        let vals = match r.read_transport_values(hdr.protocol_version, 0) {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        if i < keys.len() {
                            let div = self.db.lock().unwrap().store(&keys[i], vals);
                            diversify.push(div);
                        }
                    }
                    let mut w = BufWriter::new();
                    self.make_reply_header(&hdr, ACT_REPLY_STORE, start).write(&mut w);
                    if hdr.protocol_version >= 6 {
                        w.write_bytes(&diversify, 255);
                    }
                    w.write_upload_stats_skipped(hdr.network, hdr.protocol_version);
                    let _ = self.socket.send_to(&w.buf, src);
                }
                ACT_DATA => {
                    let dp = match DataPacket::read(&mut r, hdr.protocol_version) {
                        Ok(d) => d,
                        Err(_) => return,
                    };
                    self.handle_data_packet(src, &hdr, dp);
                }
                _ => {}
            }
        } else {
            let mut r = BufReader::new(data);
            if let Ok(hdr) = ReplyHeader::read(&mut r) {
                let tx = self.pending_replies.lock().unwrap().remove(&hdr.transaction_id);
                if let Some(sender) = tx {
                    let _ = sender.send((src, data.to_vec()));
                }
            }
        }
    }

    fn handle_data_packet(&self, src: SocketAddr, hdr: &RequestHeader, dp: DataPacket) {
        let map_key = (dp.transfer_key.clone(), dp.key.clone(), src);
        if !(0..=1_048_576).contains(&dp.total_length) || dp.start_position < 0 { return; }
        match dp.packet_type {
            PT_WRITE_REPLY => {} // ACK only; the response is a reverse write.
            PT_READ_REPLY => {
                // Reassemble chunked reply
                let full_opt = {
                    let mut reasm = self.reassembly.lock().unwrap();
                    let total = dp.total_length.max(0) as usize;
                    let start = dp.start_position.max(0) as usize;
                    let entry = reasm.entry(map_key.clone()).or_insert_with(|| Reassembly {
                        total_length: total,
                        buf: vec![0u8; total],
                        received: 0,
                    });
                    if total == 0 {
                        reasm.remove(&map_key);
                        Some(Vec::new())
                    } else if start + dp.data.len() <= entry.buf.len() {
                        entry.buf[start..start + dp.data.len()].copy_from_slice(&dp.data);
                        entry.received += dp.data.len();
                        if entry.received >= entry.total_length {
                            let done = reasm.remove(&map_key).unwrap();
                            Some(done.buf)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(full) = full_opt {
                    let tx = self.pending_data.lock().unwrap().remove(&map_key);
                    if let Some(sender) = tx {
                        let _ = sender.send(full);
                    }
                }
            }
            PT_READ_REQUEST => {
                let handler = self.handlers.lock().unwrap().read.get(&dp.transfer_key).cloned();
                if let Some(h) = handler {
                    if let Some(reply_data) = h(src, &dp.key) {
                        self.send_data_chunks(src, hdr.protocol_version, PT_READ_REPLY, &dp.transfer_key, &dp.key, &reply_data);
                    }
                }
            }
            PT_WRITE_REQUEST => {
                // Reassemble incoming write request
                let full_opt = {
                    let mut reasm = self.reassembly.lock().unwrap();
                    let total = dp.total_length.max(0) as usize;
                    let start = dp.start_position.max(0) as usize;
                    let entry = reasm.entry(map_key.clone()).or_insert_with(|| Reassembly {
                        total_length: total,
                        buf: vec![0u8; total],
                        received: 0,
                    });
                    if total == 0 {
                        reasm.remove(&map_key);
                        Some(Vec::new())
                    } else if start + dp.data.len() <= entry.buf.len() {
                        entry.buf[start..start + dp.data.len()].copy_from_slice(&dp.data);
                        entry.received += dp.data.len();
                        if entry.received >= entry.total_length {
                            let done = reasm.remove(&map_key).unwrap();
                            Some(done.buf)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(full) = full_opt {
                    let mut w = BufWriter::new();
                    let mut ack = self.make_req_header(ACT_DATA, self.new_tx_id(), hdr.protocol_version);
                    ack.connection_id = hdr.connection_id;
                    ack.write(&mut w);
                    DataPacket {
                        packet_type: PT_WRITE_REPLY,
                        transfer_key: dp.transfer_key.clone(), key: dp.key.clone(),
                        start_position: 0, length: full.len() as i32, total_length: 0, data: Vec::new(),
                    }.write(&mut w, hdr.protocol_version);
                    let _ = self.socket.send_to(&w.buf, src);
                    if let Some(tx) = self.pending_data.lock().unwrap().remove(&map_key) {
                        let _ = tx.send(full);
                        return;
                    }
                    let handler = self.handlers.lock().unwrap().write.get(&dp.transfer_key).cloned();
                    if let Some(h) = handler {
                        if let Some(reply_data) = h(src, &dp.key, &full) {
                            self.send_data_chunks(src, hdr.protocol_version, PT_WRITE_REQUEST, &dp.transfer_key, &dp.key, &reply_data);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn send_data_chunks(
        &self,
        dst: SocketAddr,
        proto: u8,
        packet_type: u8,
        transfer_key: &[u8],
        key: &[u8],
        payload: &[u8],
    ) {
        let connection_id = random_u64() as i64 | i64::MIN;
        let total = payload.len();
        if total == 0 {
            let mut w = BufWriter::new();
            let tx_id = self.new_tx_id();
            let mut header = self.make_req_header(ACT_DATA, tx_id, proto);
            header.connection_id = connection_id;
            header.write(&mut w);
            DataPacket {
                packet_type,
                transfer_key: transfer_key.to_vec(),
                key: key.to_vec(),
                start_position: 0,
                length: 0,
                total_length: 0,
                data: Vec::new(),
            }
            .write(&mut w, proto);
            let _ = self.socket.send_to(&w.buf, dst);
            return;
        }
        let mut offset = 0usize;
        while offset < total {
            let end = (offset + MAX_DATA_SIZE).min(total);
            let chunk = &payload[offset..end];
            let mut w = BufWriter::new();
            let tx_id = self.new_tx_id();
            let mut header = self.make_req_header(ACT_DATA, tx_id, proto);
            header.connection_id = connection_id;
            header.write(&mut w);
            DataPacket {
                packet_type,
                transfer_key: transfer_key.to_vec(),
                key: key.to_vec(),
                start_position: offset as i32,
                length: chunk.len() as i32,
                total_length: total as i32,
                data: chunk.to_vec(),
            }
            .write(&mut w, proto);
            let _ = self.socket.send_to(&w.buf, dst);
            offset = end;
        }
    }

    fn rpc_call(&self, dst: SocketAddr, tx_id: i32, pkt: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let (tx, rx) = mpsc::channel();
        self.pending_replies.lock().unwrap().insert(tx_id, tx);
        if let Err(e) = self.socket.send_to(pkt, dst) {
            self.pending_replies.lock().unwrap().remove(&tx_id);
            return Err(format!("send_to {} failed: {}", dst, e));
        }
        match rx.recv_timeout(timeout) {
            Ok((_src, reply)) => Ok(reply),
            Err(_) => {
                self.pending_replies.lock().unwrap().remove(&tx_id);
                Err(format!("RPC timeout waiting for {}", dst))
            }
        }
    }

    pub fn ping(&self, dst: SocketAddr, timeout: Duration) -> Result<Duration, String> {
        let tx_id = self.new_tx_id();
        let mut w = BufWriter::new();
        self.make_req_header(ACT_REQUEST_PING, tx_id, self.proto).write(&mut w);
        if self.proto >= 52 {
            w.u8(0); // alt_req_count = 0
        }
        w.write_upload_stats_skipped(self.network, self.proto);
        let t0 = Instant::now();
        let reply = self.rpc_call(dst, tx_id, &w.buf, timeout)?;
        let rtt = t0.elapsed();
        let mut r = BufReader::new(&reply);
        let hdr = ReplyHeader::read(&mut r)?;
        if hdr.action == ACT_REPLY_ERROR {
            if r.i32()? == 1 {
                *self.advertised.lock().unwrap() = r.read_address()?;
            }
            return Err(format!("error reply from {}", dst));
        }
        if hdr.action != ACT_REPLY_PING {
            return Err(format!("unexpected action {}", hdr.action));
        }
        let id = compute_node_id(dst.ip(), dst.port(), hdr.protocol_version);
        self.routing.lock().unwrap().upsert(DhtContact {
            id,
            addr: dst,
            protocol_version: hdr.protocol_version,
            last_seen: now_ms(),
        });
        Ok(rtt)
    }

    pub fn find_node(&self, dst: SocketAddr, target: &[u8; 20], timeout: Duration) -> Result<(i32, Vec<DhtContact>), String> {
        let tx_id = self.new_tx_id();
        let mut w = BufWriter::new();
        self.make_req_header(ACT_REQUEST_FIND_NODE, tx_id, self.proto).write(&mut w);
        w.write_bytes(target, 64);
        if self.proto >= 22 {
            w.i32(NODE_STATUS_ROUTABLE);
            w.i32(self.routing.lock().unwrap().len().max(1) as i32);
        }
        w.write_upload_stats_skipped(self.network, self.proto);
        let reply = self.rpc_call(dst, tx_id, &w.buf, timeout)?;
        let mut r = BufReader::new(&reply);
        let hdr = ReplyHeader::read(&mut r)?;
        if hdr.action == ACT_REPLY_ERROR {
            return Err(format!("error reply from {}", dst));
        }
        if hdr.action != ACT_REPLY_FIND_NODE {
            return Err(format!("unexpected action {}", hdr.action));
        }
        let random_id = if hdr.protocol_version >= 7 { r.i32()? } else { 0 };
        if hdr.protocol_version >= 12 {
            let _node_status = r.i32()?;
        }
        if hdr.protocol_version >= 13 {
            let _dht_size = r.i32()?;
        }
        if hdr.protocol_version >= 10 {
            let _ = r.skip_vivaldi(hdr.protocol_version);
        }
        let contacts = r.read_contacts()?;
        for c in &contacts {
            self.routing.lock().unwrap().upsert(c.clone());
        }
        Ok((random_id, contacts))
    }

    pub fn find_value(
        &self,
        dst: SocketAddr,
        key: &[u8; 20],
        flags: u8,
        max_values: u8,
        timeout: Duration,
    ) -> Result<(Vec<TransportValue>, Vec<DhtContact>), String> {
        let tx_id = self.new_tx_id();
        let mut w = BufWriter::new();
        self.make_req_header(ACT_REQUEST_FIND_VALUE, tx_id, self.proto).write(&mut w);
        w.write_bytes(key, 64);
        w.u8(flags);
        w.u8(max_values);
        let reply = self.rpc_call(dst, tx_id, &w.buf, timeout)?;
        let mut r = BufReader::new(&reply);
        let hdr = ReplyHeader::read(&mut r)?;
        if hdr.action == ACT_REPLY_ERROR {
            return Err(format!("error reply from {}", dst));
        }
        if hdr.action != ACT_REPLY_FIND_VALUE {
            return Err(format!("unexpected action {}", hdr.action));
        }
        if hdr.protocol_version >= 6 {
            let _has_cont = r.bool()?;
        }
        let is_value = r.bool()?;
        if is_value {
            if hdr.protocol_version >= 6 {
                let _div_type = r.u8()?;
            }
            let vals = r.read_transport_values(hdr.protocol_version, 0)?;
            Ok((vals, Vec::new()))
        } else {
            let contacts = r.read_contacts()?;
            for c in &contacts {
                self.routing.lock().unwrap().upsert(c.clone());
            }
            Ok((Vec::new(), contacts))
        }
    }

    pub fn store(
        &self,
        dst: SocketAddr,
        random_id: i32,
        key: &[u8; 20],
        value: &[u8],
        flags: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        if value.len() > MAX_VALUE_SIZE {
            return Err(format!("value {} bytes exceeds MAX_VALUE_SIZE {}", value.len(), MAX_VALUE_SIZE));
        }
        let tv = TransportValue {
            version: 0,
            creation_time: now_ms(),
            value: value.to_vec(),
            originator: self.self_contact(),
            flags,
            life_hours: 8,
            replication_control: 0xFF,
        };
        let tx_id = self.new_tx_id();
        let mut w = BufWriter::new();
        self.make_req_header(ACT_REQUEST_STORE, tx_id, self.proto).write(&mut w);
        if self.proto >= 7 {
            w.i32(random_id);
        }
        w.write_bytes_array(&[key.to_vec()], 255);
        w.write_len(1, 255);
        w.write_transport_values(&[tv], self.proto, 0);
        let reply = self.rpc_call(dst, tx_id, &w.buf, timeout)?;
        let mut r = BufReader::new(&reply);
        let hdr = ReplyHeader::read(&mut r)?;
        if hdr.action == ACT_REPLY_ERROR {
            return Err(format!("error reply from {}", dst));
        }
        if hdr.action != ACT_REPLY_STORE {
            return Err(format!("unexpected action {}", hdr.action));
        }
        let diversify = if hdr.protocol_version >= 6 {
            r.read_bytes(255)?
        } else {
            Vec::new()
        };
        Ok(diversify)
    }

    // Seeds may ignore PING. Ask a returned contact for our public endpoint.
    fn bootstrap_key(&self, key: &[u8; 20], seeds: &[SocketAddr], timeout: Duration) {
        if !self.advertised.lock().unwrap().ip().is_unspecified() { return; }
        for &seed in seeds {
            if seed.ip().is_loopback() || seed.ip().is_unspecified() { continue; }
            if let Ok((_, peers)) = self.find_node(seed, key, timeout) {
                for peer in peers.iter().take(3) {
                    let _ = self.ping(peer.addr, timeout.min(Duration::from_millis(1500)));
                    if !self.advertised.lock().unwrap().ip().is_unspecified() { return; }
                }
            }
        }
    }

    /// Recursive Kademlia FIND_NODE lookup returning `(contact, random_id)` pairs closest to `target`.
    pub fn lookup_nodes(&self, target: &[u8; 20], bootstrap: &[SocketAddr], timeout: Duration) -> Vec<(DhtContact, i32)> {
        let mut seen: HashSet<SocketAddr> = HashSet::new();
        let mut queue: Vec<SocketAddr> = Vec::new();
        for &a in bootstrap {
            if seen.insert(a) {
                queue.push(a);
            }
        }
        for c in self.routing.lock().unwrap().closest(target, K_DEFAULT) {
            if seen.insert(c.addr) {
                queue.push(c.addr);
            }
        }
        let mut results: Vec<(DhtContact, i32)> = Vec::new();
        let mut queried = 0usize;
        while let Some(addr) = queue.first().cloned() {
            queue.remove(0);
            if queried >= 12 {
                break;
            }
            queried += 1;
            if let Ok((rid, contacts)) = self.find_node(addr, target, timeout) {
                let id = compute_node_id(addr.ip(), addr.port(), self.proto);
                results.push((
                    DhtContact { id, addr, protocol_version: self.proto, last_seen: now_ms() },
                    rid,
                ));
                for c in contacts {
                    if c.addr != self.local_addr && seen.insert(c.addr) {
                        queue.push(c.addr);
                    }
                }
            }
            queue.sort_by_key(|a| xor_distance(&compute_node_id(a.ip(), a.port(), self.proto), target));
        }
        results.sort_by_key(|(c, _)| xor_distance(&c.id, target));
        results
    }

    /// Stores a value locally and on the closest reachable DHT nodes (using their `random_id`).
    pub fn store_value(&self, key: &[u8; 20], value: &[u8], flags: u16, bootstrap: &[SocketAddr], timeout: Duration) -> Result<usize, String> {
        self.bootstrap_key(key, bootstrap, timeout);
        let tv = TransportValue {
            version: 0,
            creation_time: now_ms(),
            value: value.to_vec(),
            originator: self.self_contact(),
            flags,
            life_hours: 8,
            replication_control: 0xFF,
        };
        self.db.lock().unwrap().store(key, vec![tv]);
        let nodes = self.lookup_nodes(key, bootstrap, timeout);
        let mut stored = 0usize;
        for (c, rid) in nodes.into_iter().take(5) {
            if self.store(c.addr, rid, key, value, flags, timeout).is_ok() {
                stored += 1;
            }
        }
        Ok(stored)
    }

    /// Recursive FIND_VALUE lookup across closest nodes and local DB.
    pub fn get_values(&self, key: &[u8; 20], max_values: u8, bootstrap: &[SocketAddr], timeout: Duration) -> Vec<TransportValue> {
        let mut out: Vec<TransportValue> = Vec::new();
        self.bootstrap_key(key, bootstrap, timeout);
        let mut seen_vals: HashSet<(SocketAddr, Vec<u8>)> = HashSet::new();
        let mut seen_addrs: HashSet<SocketAddr> = HashSet::new();
        let mut queue: Vec<SocketAddr> = Vec::new();
        for &a in bootstrap {
            if seen_addrs.insert(a) {
                queue.push(a);
            }
        }
        for c in self.routing.lock().unwrap().closest(key, K_DEFAULT) {
            if seen_addrs.insert(c.addr) {
                queue.push(c.addr);
            }
        }
        let mut queried = 0usize;
        while let Some(addr) = queue.first().cloned() {
            queue.remove(0);
            if queried >= 12 || out.len() >= max_values as usize {
                break;
            }
            queried += 1;
            if let Ok((vals, contacts)) = self.find_value(addr, key, 0, max_values, timeout) {
                for v in vals {
                    if seen_vals.insert((v.originator.addr, v.value.clone())) {
                        out.push(v);
                    }
                }
                for c in contacts {
                    if c.addr != self.local_addr && seen_addrs.insert(c.addr) {
                        queue.push(c.addr);
                    }
                }
            }
            queue.sort_by_key(|a| xor_distance(&compute_node_id(a.ip(), a.port(), self.proto), key));
        }
        if out.is_empty() {
            let (_, local) = self.db.lock().unwrap().get(key, max_values as usize);
            out = local;
        }
        out
    }

    /// `DHTUDPPacketData` write/call RPC: sends `payload` via `PT_WRITE_REQUEST` and awaits a reverse `PT_WRITE_REQUEST`.
    pub fn data_call(
        &self,
        dst: SocketAddr,
        transfer_key: &[u8],
        key: &[u8],
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let map_key = (transfer_key.to_vec(), key.to_vec(), dst);
        let (tx, rx) = mpsc::channel();
        self.pending_data.lock().unwrap().insert(map_key.clone(), tx);
        self.send_data_chunks(dst, self.proto, PT_WRITE_REQUEST, transfer_key, key, payload);
        match rx.recv_timeout(timeout) {
            Ok(data) => Ok(data),
            Err(_) => {
                self.pending_data.lock().unwrap().remove(&map_key);
                Err(format!("ACT_DATA call timeout to {}", dst))
            }
        }
    }

    /// `DHTUDPPacketData` read RPC: sends `PT_READ_REQUEST` and awaits `PT_READ_REPLY`.
    pub fn data_read(
        &self,
        dst: SocketAddr,
        transfer_key: &[u8],
        key: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let map_key = (transfer_key.to_vec(), key.to_vec(), dst);
        let (tx, rx) = mpsc::channel();
        self.pending_data.lock().unwrap().insert(map_key.clone(), tx);
        self.send_data_chunks(dst, self.proto, PT_READ_REQUEST, transfer_key, key, &[]);
        match rx.recv_timeout(timeout) {
            Ok(data) => Ok(data),
            Err(_) => {
                self.pending_data.lock().unwrap().remove(&map_key);
                Err(format!("ACT_DATA read timeout to {}", dst))
            }
        }
    }
}

pub fn resolve_addr(s: &str) -> Result<SocketAddr, String> {
    s.to_socket_addrs()
        .map_err(|e| format!("failed to resolve '{}': {}", s, e))?
        .next()
        .ok_or_else(|| format!("no addresses found for '{}'", s))
}

pub fn format_id(id: &[u8]) -> String {
    crypto::to_hex_lower(id)
}
