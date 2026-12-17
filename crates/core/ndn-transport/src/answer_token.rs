//! The per-Interest answer token a forwarder issues to a face that answers
//! its own Interests (see `docs/specs/answers-to-asker.md`).
//!
//! It travels as the NDNLPv2 `PitToken` (0x62): beside the bytes on an
//! in-process face ([`crate::Transport::send_interest_with_token`]), LP-framed
//! on a local stream face with the `ANSWER_TOKENS` option. The producer echoes
//! it unchanged on its answer together with the `PrivateAnswer` marker
//! (0x0371), and the forwarder then delivers that Data to the one Interest the
//! token names.

/// A 13-octet answer token: kind `0x01` ‖ the 8-octet PIT key (big-endian)
/// ‖ the 4-octet nonce (big-endian) of the in-record it was issued for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AnswerToken(pub [u8; 13]);

impl AnswerToken {
    /// Kind octet of an answer token. Other kinds share the `PitToken` field
    /// and never decode as an `AnswerToken`.
    pub const KIND_ANSWER: u8 = 0x01;
    /// Encoded length.
    pub const LEN: usize = 13;

    /// The token for the in-record with `nonce` of the PIT entry `pit_key`.
    pub fn new(pit_key: u64, nonce: u32) -> Self {
        let mut v = [0u8; Self::LEN];
        v[0] = Self::KIND_ANSWER;
        v[1..9].copy_from_slice(&pit_key.to_be_bytes());
        v[9..].copy_from_slice(&nonce.to_be_bytes());
        Self(v)
    }

    /// Parse a `PitToken` value; `None` unless it is 13 octets of kind `0x01`.
    pub fn parse(value: &[u8]) -> Option<Self> {
        let v: [u8; Self::LEN] = value.try_into().ok()?;
        (v[0] == Self::KIND_ANSWER).then_some(Self(v))
    }

    /// The PIT key the token names.
    pub fn pit_key(&self) -> u64 {
        u64::from_be_bytes(self.0[1..9].try_into().expect("8 octets"))
    }

    /// The nonce of the in-record the token was issued for.
    pub fn nonce(&self) -> u32 {
        u32::from_be_bytes(self.0[9..].try_into().expect("4 octets"))
    }

    /// The `PitToken` value octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The LP frame a producer sends as its private answer: `PitToken`
    /// (this token) + `CachePolicy` NoCache + `PrivateAnswer` marker +
    /// `Fragment` (`data`, a bare Data).
    pub fn frame_answer(&self, data: &[u8]) -> bytes::Bytes {
        use ndn_packet::lp::{CachePolicyType, LpHeaders, encode_lp_with_headers};
        encode_lp_with_headers(
            data,
            &LpHeaders {
                pit_token: Some(bytes::Bytes::copy_from_slice(&self.0)),
                cache_policy: Some(CachePolicyType::NoCache),
                private_answer: true,
                ..LpHeaders::default()
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_frame_carries_token_marker_and_no_cache() {
        use ndn_packet::lp::{CachePolicyType, LpPacket};
        let t = AnswerToken::new(3, 4);
        let data = bytes::Bytes::from_static(&[0x06, 0x00]);
        let lp = LpPacket::decode(t.frame_answer(&data)).expect("an answer frame decodes");
        assert_eq!(lp.pit_token.as_deref(), Some(t.as_bytes()));
        assert!(lp.private_answer);
        assert_eq!(lp.cache_policy, Some(CachePolicyType::NoCache));
        assert_eq!(lp.fragment, Some(data));
    }

    #[test]
    fn a_token_round_trips_its_key_and_nonce() {
        let t = AnswerToken::new(0x0102_0304_0506_0708, 0xA1B2_C3D4);
        assert_eq!(t.0[0], AnswerToken::KIND_ANSWER);
        assert_eq!(t.pit_key(), 0x0102_0304_0506_0708);
        assert_eq!(t.nonce(), 0xA1B2_C3D4);
        assert_eq!(AnswerToken::parse(t.as_bytes()), Some(t));
    }

    #[test]
    fn only_thirteen_octets_of_kind_one_parse() {
        let t = AnswerToken::new(1, 2);
        let mut other_kind = t.0;
        other_kind[0] = 0x02;
        assert_eq!(AnswerToken::parse(&other_kind), None);
        assert_eq!(AnswerToken::parse(&t.0[..12]), None);
        assert_eq!(AnswerToken::parse(&[]), None);
        let mut long = t.0.to_vec();
        long.push(0);
        assert_eq!(AnswerToken::parse(&long), None);
    }
}
