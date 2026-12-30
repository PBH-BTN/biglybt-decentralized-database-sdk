use super::{bencode, ChatMessage};
use std::collections::HashMap;

impl ChatMessage {
    pub fn conversation_id(&self) -> &[u8] {
        self.signature.get(..12).unwrap_or(&self.msg_id)
    }
}

fn metadata(m: &ChatMessage) -> (Option<Vec<u8>>, i64) {
    let Ok(payload) = bencode::decode(&m.content) else {
        return (None, 0);
    };
    let pre = payload
        .get("pre")
        .and_then(|v| v.as_bytes())
        .map(|b| b.to_vec());
    let seq = payload.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
    (pre, seq)
}

pub(super) fn next_link(history: &[ChatMessage]) -> (Option<Vec<u8>>, Option<i64>) {
    let Some(last) = history.last() else {
        return (None, None);
    };
    let mut next = 1;
    for m in history.iter().rev() {
        let seq = metadata(m).1;
        if seq > 0 && seq <= i64::MAX - next {
            next += seq;
            break;
        }
        next += 1;
    }
    (Some(last.conversation_id().to_vec()), Some(next))
}

struct Graph {
    children: Vec<Vec<usize>>,
    // None means timestamp-only. Otherwise compare sequence before time.
    keys: Vec<(Option<i64>, i64, usize)>,
}

impl Graph {
    fn merge(&self, a: Vec<usize>, b: Vec<usize>) -> Vec<usize> {
        let mut out = Vec::with_capacity(a.len() + b.len());
        let (mut i, mut j) = (0, 0);
        while i < a.len() && j < b.len() {
            let (x, t, u) = self.keys[a[i]];
            let (y, s, v) = self.keys[b[j]];
            let first = match (x, y) {
                (Some(x), Some(y)) if x != y => x < y,
                _ => (t, u) < (s, v),
            };
            if first {
                out.push(a[i]);
                i += 1;
            } else {
                out.push(b[j]);
                j += 1;
            }
        }
        out.extend_from_slice(&a[i..]);
        out.extend_from_slice(&b[j..]);
        out
    }

    fn branch(&self, i: usize, seen: &mut [bool]) -> Vec<usize> {
        seen[i] = true;
        let mut tail = vec![];
        for &child in &self.children[i] {
            tail = self.merge(tail, self.branch(child, seen));
        }
        let mut result = vec![i];
        result.extend(tail);
        result
    }
}

pub(super) fn order(messages: Vec<ChatMessage>) -> Vec<ChatMessage> {
    let mut ids = HashMap::new();
    for (i, m) in messages.iter().enumerate() {
        ids.insert(m.conversation_id(), i);
        ids.insert(m.msg_id.as_slice(), i);
    }
    let n = messages.len();
    let mut graph = Graph {
        children: vec![vec![]; n],
        keys: vec![],
    };
    let mut linked = vec![false; n];
    for (i, m) in messages.iter().enumerate() {
        let (pre, seq) = metadata(m);
        if let Some(&p) = pre.as_deref().and_then(|key| ids.get(key)) {
            graph.children[p].push(i);
            linked[i] = true;
        }
        graph
            .keys
            .push(((pre.is_some() || seq != 0).then_some(seq), m.created_at, i));
    }
    let mut seen = vec![false; n];
    let mut roots = vec![];
    for (i, &has_parent) in linked.iter().enumerate() {
        if !has_parent && !graph.children[i].is_empty() {
            roots = graph.merge(roots, graph.branch(i, &mut seen));
        }
    }
    // Standalone messages and malformed cycles have no reachable root.
    let (mut numbered, mut timed): (Vec<_>, Vec<_>) = (0..n)
        .filter(|&i| !seen[i])
        .partition(|&i| graph.keys[i].0.is_some());
    numbered.sort_by_key(|&i| graph.keys[i]);
    timed.sort_by_key(|&i| graph.keys[i]);
    graph
        .merge(graph.merge(roots, numbered), timed)
        .into_iter()
        .map(|i| messages[i].clone())
        .collect()
}

#[test]
fn late_parent_and_fork() {
    fn item(id: u8, time: i64, pre: Option<&[u8]>, seq: Option<i64>) -> ChatMessage {
        ChatMessage {
            node_uid: [id; 8],
            msg_id: [id; 8],
            signature: vec![id; 54],
            created_at: time,
            content: super::encode_buddy_payload("test", "body", seq, pre, 0, None),
            age_secs: 0,
            pub_key: None,
            contact: None,
            contact_version: 0,
        }
    }
    let mut author = item(0, 0, None, None);
    let mut pk = [0; 49];
    pk[8..11].copy_from_slice(&[0xa5, 0x6c, 0x73]);
    author.pub_key = Some(pk);
    assert_eq!(author.display_name(""), "A56C73");
    assert_eq!(author.display_name("Alice"), "Alice");
    let parent = item(1, 30, None, None);
    let child = item(2, 10, Some(parent.conversation_id()), Some(2));
    let sibling = item(3, 5, Some(&parent.msg_id), Some(3));
    let result = order(vec![sibling, child, parent]);
    assert_eq!(
        result.iter().map(|m| m.msg_id[0]).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(next_link(&result), (Some(vec![3; 12]), Some(4)));
    assert_eq!(next_link(&[]), (None, None));
}
