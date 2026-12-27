use super::RoutedConnectionIdGenerator;
use crate::ConnectionIdGenerator as _;
use rama_quic_proto::{
    ConnectionId, MAX_CID_SIZE, Version,
    packet::{FixedLengthConnectionIdParser, RoutingPacket},
};

/// Only route a datagram as a whole if all coalesced packets agree.
pub(crate) fn destination(mut bytes: &[u8]) -> Option<(ConnectionId, bool)> {
    let parser = FixedLengthConnectionIdParser::new(MAX_CID_SIZE);
    let parse = |b| RoutingPacket::decode(b, &parser, &[Version::V1, Version::V2], true).ok();
    let first = parse(bytes)?;
    let id = *first.dst_cid();
    let initial = first.is_initial() && bytes.len() >= 1200 && id.len() >= 8;
    bytes = &bytes[first.data().len()..];
    while !bytes.is_empty() {
        let next = parse(bytes)?;
        if *next.dst_cid() != id {
            return None;
        }
        bytes = &bytes[next.data().len()..];
    }
    Some((id, initial))
}

/// Validated issuer cache, independent of the admission policy for Initials.
/// Entries are exact CID matches. Eviction only costs another key scan.
pub(crate) struct IssuedCids<T> {
    keys: Vec<(T, RoutedConnectionIdGenerator)>,
    validated: Box<[Option<(ConnectionId, T)>]>,
}

impl<T: Copy + Eq> IssuedCids<T> {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            keys: Vec::new(),
            validated: vec![None; limit.min(1024).next_power_of_two()].into_boxed_slice(),
        }
    }

    pub(crate) fn contains(&self, id: T) -> bool {
        self.keys.iter().any(|(known, _)| *known == id)
    }

    pub(crate) fn register(&mut self, id: T, issuer: RoutedConnectionIdGenerator) -> bool {
        if self.contains(id) {
            return false;
        }
        self.keys.push((id, issuer));
        true
    }

    pub(crate) fn retire(&mut self, id: T) {
        self.keys.retain(|(known, _)| *known != id);
        for slot in &mut self.validated {
            if slot.is_some_and(|(_, known)| known == id) {
                *slot = None;
            }
        }
    }

    pub(crate) fn lookup(&mut self, id: ConnectionId) -> Option<T> {
        // The random nonce supplies uniformly distributed index bits.
        // Never install unverified IDs or use the index alone for routing.
        if id.len() == MAX_CID_SIZE {
            let index =
                usize::from(u16::from_be_bytes([id[0], id[1]])) & (self.validated.len() - 1);
            let slot = &mut self.validated[index];
            if let Some((cached, generation)) = *slot
                && cached == id
            {
                return Some(generation);
            }
            if let Some((generation, _)) =
                self.keys.iter().find(|(_, key)| key.validate(&id).is_ok())
            {
                *slot = Some((id, *generation));
                return Some(*generation);
            }
        }
        None
    }
}
