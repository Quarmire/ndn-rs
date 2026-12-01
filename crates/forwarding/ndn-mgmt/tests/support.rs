//! Helpers shared by the suite's modules.

use bytes::Bytes;
use ndn_packet::Data;
use ndn_packet::lp::{LpPacket, is_lp_packet};

/// The Data a management answer carries. Management sends every answer
/// `CachePolicy = NoCache` (no answer is kept in a Content Store), so it
/// reaches a local face in an LpPacket; a reader takes the Data out of it.
pub fn mgmt_data(wire: Bytes) -> Result<Data, ndn_packet::PacketError> {
    let wire = if is_lp_packet(&wire) {
        LpPacket::decode(wire)?
            .fragment
            .ok_or(ndn_packet::PacketError::MalformedPacket(
                "an LpPacket without a fragment".into(),
            ))?
    } else {
        wire
    };
    Data::decode(wire)
}
