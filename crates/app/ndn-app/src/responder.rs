//! Reply builder passed to [`Producer::serve`](crate::Producer::serve)
//! handlers.

use std::sync::Arc;

use bytes::Bytes;

use ndn_packet::encode::DataBuilder;
use ndn_packet::lp::encode_lp_nack;
use ndn_packet::{NackReason, Name};
use ndn_security::SignWith;

use crate::AppError;
use crate::connection::{Connection, LpInfo};
use crate::signing::DataSigner;
use ndn_transport::{AnswerToken, FaceId};

/// Single-use: call exactly one of [`Self::respond`],
/// [`Self::respond_bytes`], [`Self::answer`], [`Self::answer_bytes`], or
/// [`Self::nack`]. Dropping silently discards the Interest.
///
/// `respond*` is a public reply: the forwarder hands the Data to every
/// pending Interest it matches, a standing CanBePrefix subscription under
/// the name included. `answer*` is a private reply to this Interest only
/// (`docs/specs/answers-to-asker.md`).
pub struct Responder {
    conn: Arc<dyn Connection>,
    /// Needed to encode a valid Nack reply (NDNLPv2 §5.2).
    interest_wire: Bytes,
    /// Set when the `Producer`(crate::Producer) was configured with
    /// [`with_signer`](crate::Producer::with_signer) or
    /// [`with_signers`](crate::Producer::with_signers); makes
    /// [`respond`](Self::respond) sign instead of emitting a bare digest.
    signer: Option<DataSigner>,
    /// The face the Interest arrived over at the forwarder, when the connection said.
    ingress: Option<FaceId>,
    /// The answer token the forwarder issued for the Interest, when it issued one.
    token: Option<AnswerToken>,
}

impl Responder {
    pub(crate) fn new(
        conn: Arc<dyn Connection>,
        interest_wire: Bytes,
        signer: Option<DataSigner>,
    ) -> Self {
        Self {
            conn,
            interest_wire,
            signer,
            ingress: None,
            token: None,
        }
    }

    /// Record what the connection said of the Interest ([`LpInfo`]): the face it arrived
    /// over at the forwarder and the answer token issued for it.
    pub(crate) fn arriving(mut self, lp: LpInfo) -> Self {
        self.ingress = lp.incoming_face_id;
        self.token = lp.answer_token;
        self
    }

    /// The face the Interest arrived over at the forwarder: the first hop toward whoever
    /// asked, which a reply will go back over. `None` when the connection does not say (an
    /// external one, or a producer that reads without the local fields).
    pub fn incoming_face(&self) -> Option<FaceId> {
        self.ingress
    }

    /// The answer token the forwarder issued for this Interest
    /// ([`LpInfo::answer_token`](crate::LpInfo::answer_token)), which
    /// [`answer`](Self::answer) echoes. `None` when the face the Interest
    /// arrived on does not receive answer tokens; `answer` then refuses.
    pub fn answer_token(&self) -> Option<AnswerToken> {
        self.token
    }

    /// Send a pre-built `wire` (Data or LP packet) as a public reply.
    pub async fn respond_bytes(self, wire: Bytes) -> Result<(), AppError> {
        self.conn.send(wire).await
    }

    /// [`respond_bytes`](Self::respond_bytes) with NDNLPv2 headers on the reply
    /// ([`Connection::send_with`]): `wire` is a bare Data, which
    /// goes out in an LpPacket that carries `headers` (a `CachePolicy`, a `SideRoute`).
    pub async fn respond_bytes_with(
        self,
        wire: Bytes,
        headers: ndn_packet::lp::LpHeaders,
    ) -> Result<(), AppError> {
        self.conn.send_with(wire, headers).await
    }

    /// Build and send a `Data` for `name` + `content`. If the producer was
    /// configured with a signer, the reply is **signed**: with that signer,
    /// or — for [`with_signers`](crate::Producer::with_signers) — with the
    /// key the device's identities choose for `name`; when none may sign
    /// `name` nothing is sent and the error says why
    /// ([`AppError::Signing`]). Without a signer the reply carries a
    /// `DigestSha256` (integrity, not authorship). For full control over the
    /// wire (custom signing, pre-built packets) use
    /// [`respond_bytes`](Self::respond_bytes).
    pub async fn respond(self, name: Name, content: impl Into<Bytes>) -> Result<(), AppError> {
        let wire = self.data(name, content.into())?;
        self.conn.send(wire).await
    }

    /// Answer this Interest only: build the `Data` for `name` + `content` as
    /// [`respond`](Self::respond) does (signed when the producer has a
    /// signer) and send it LP-framed with this Interest's answer token, the
    /// `PrivateAnswer` marker and `CachePolicy` NoCache
    /// ([`AnswerToken::frame_answer`]). The forwarder delivers it to the
    /// asker alone — never to a standing CanBePrefix subscriber under the
    /// name, never into its content store.
    ///
    /// Fails with [`AppError::NoAnswerToken`], sending nothing, when the
    /// Interest carries no token: the face it arrived on does not receive
    /// answer tokens. Enable `ANSWER_TOKENS` on the producer's face or serve
    /// over an in-process face; use [`respond`](Self::respond) for a public
    /// reply.
    pub async fn answer(self, name: Name, content: impl Into<Bytes>) -> Result<(), AppError> {
        let token = self.token.ok_or(AppError::NoAnswerToken)?;
        let wire = self.data(name, content.into())?;
        self.conn.send(token.frame_answer(&wire)).await
    }

    /// [`answer`](Self::answer) with a pre-built bare Data `wire` (custom
    /// signing): sent LP-framed with the answer token and the
    /// `PrivateAnswer` marker. Fails with [`AppError::NoAnswerToken`],
    /// sending nothing, when the Interest carries no token.
    pub async fn answer_bytes(self, wire: Bytes) -> Result<(), AppError> {
        let token = self.token.ok_or(AppError::NoAnswerToken)?;
        self.conn.send(token.frame_answer(&wire)).await
    }

    /// The Data for `name` + `content`, signed as [`respond`](Self::respond) says.
    fn data(&self, name: Name, content: Bytes) -> Result<Bytes, AppError> {
        let signer = match &self.signer {
            Some(signing) => Some(signing.signer_for(&name)?),
            None => None,
        };
        let builder = DataBuilder::new(name, &content);
        match signer {
            Some(signer) => builder
                .sign_with_sync(&*signer)
                .map_err(|e| AppError::Protocol(e.to_string())),
            None => Ok(builder.build()),
        }
    }

    pub async fn nack(self, reason: NackReason) -> Result<(), AppError> {
        let nack_wire = encode_lp_nack(reason, &self.interest_wire);
        self.conn.send(nack_wire).await
    }
}
