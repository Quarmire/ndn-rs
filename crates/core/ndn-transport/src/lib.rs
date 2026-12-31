//! `ndn-transport` — async face abstraction and supporting types.
//!
//! `Face = Transport + LinkService`. `Transport` ships wire bytes per
//! physical/IPC channel; `LinkService` owns NDNLPv2 framing, IncomingFaceId,
//! and congestion-mark policy. `FaceTable` is the runtime registry of
//! type-erased faces, keyed by monotonic `FaceId`. `StreamFace` and
//! `TlvCodec` are the generic stream + framing building blocks.
//!
//! `serde` (off) — derives `Serialize`/`Deserialize` on select types.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(missing_docs)]

pub mod answer_token;
pub mod any_map;
pub mod congestion;
#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "test-support")))]
pub mod contract;
pub mod face;
pub mod face_event;
pub mod face_factory;
pub mod face_options;
pub mod face_pair_table;
pub mod face_sink;
pub mod face_table;
pub mod forwarding;
pub mod frame_pool;
pub mod link_profile;
pub mod link_service;
pub mod mac_addr;
pub mod raw_packet;
pub mod reliability;
pub mod side;
pub mod side_header;
pub mod side_stream;
pub mod stream_face;
pub mod tls;
pub mod tlv_codec;
pub mod transport;

pub use ndn_packet::fragment::DEFAULT_UDP_MTU;

/// Where the forwarder takes app and tool faces unless configured otherwise
/// (`ndn-fwd`'s `[management] face_socket`): NFD's Unix socket
/// `/run/nfd/nfd.sock`, or the named pipe `\\.\pipe\ndn` on Windows. The one
/// default every client and tool connects to.
#[cfg(not(windows))]
pub const DEFAULT_FACE_SOCKET: &str = "/run/nfd/nfd.sock";
/// Where the forwarder takes app and tool faces unless configured otherwise
/// (`ndn-fwd`'s `[management] face_socket`): NFD's Unix socket
/// `/run/nfd/nfd.sock`, or the named pipe `\\.\pipe\ndn` on Windows. The one
/// default every client and tool connects to.
#[cfg(windows)]
pub const DEFAULT_FACE_SOCKET: &str = r"\\.\pipe\ndn";

pub use answer_token::AnswerToken;
pub use any_map::AnyMap;
pub use congestion::CongestionController;
pub use face::{
    Face, FaceAddr, FaceError, FaceId, FaceKind, FacePersistency, FaceRegister, FaceRights,
    FaceScope, FaceTrust, LinkType, ip_face_uri,
};
pub use face_event::{FaceEvent, FaceLifecycleSink};
pub use face_factory::{FaceFactory, FaceParams};
pub use face_options::{
    BIT_ANSWER_TOKENS, BIT_CONGESTION_MARKING, BIT_LOCAL_FIELDS, BIT_LP_RELIABILITY,
    FACE_FLAG_BITS, FaceOption, FaceOptionError, FaceOptions, NFD_FLAG_BITS,
};
pub use face_pair_table::FacePairTable;
pub use face_sink::FaceSink;
pub use face_table::{FaceInfo, FaceTable};
pub use forwarding::{ForwardingAction, NackReason};
pub use frame_pool::{FramePool, POOLED_MIN, PoolBuf, PoolStats, SWEEP_EVERY};
pub use link_profile::LinkProfile;
pub use link_service::{
    LinkService, LinkServiceFrame, LpLinkService, PassthroughLinkService, ReliabilityCounters,
    default_link_service_for_kind,
};
pub use mac_addr::MacAddr;
pub use ndn_packet::ContentHashTarget;
pub use raw_packet::RawPacket;
pub use side::{SIDE_MARKER, SideClass, SideRefused, check_side_frame};
pub use side_header::{
    AnswerPrefix, HeaderError, QueryPrefix, SideHeader, SideKind, UpOp, UpRecord,
};
pub use side_stream::{Inbound, SidePump, SideTlvCodec};
pub use stream_face::StreamFace;
pub use tls::ClientTls;
pub use tlv_codec::TlvCodec;
pub use transport::{ErasedTransport, MtuError, PeerCredentials, PersistencyError, Transport};
