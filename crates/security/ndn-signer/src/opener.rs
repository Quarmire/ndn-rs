//! `KeyOpener`: opens a key packet to the content key it wraps (`docs/specs/signer.md` §4b).
//! No I/O here: an opener (ndn-access's `LocalOpener`, the agent's) does the checks and the
//! unwrap; this module fixes the shapes they return.

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::confidentiality::ConfidentialityError;
use ndn_security::{ContentKey, Sealed};

/// The boxed future a [`KeyOpener`] returns: `Send` on native, `?Send` on wasm32, where an
/// opener's fetches wait on the browser's timers, which are not `Send` (the workspace's
/// `cfg_attr(target_arch = "wasm32", async_trait(?Send))` rule, for a hand-boxed future).
#[cfg(not(target_arch = "wasm32"))]
pub type OpenFuture<'a, T> = crate::BoxFuture<'a, T>;
/// The boxed future a [`KeyOpener`] returns: `Send` on native, `?Send` on wasm32, where an
/// opener's fetches wait on the browser's timers, which are not `Send`.
#[cfg(target_arch = "wasm32")]
pub type OpenFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + 'a>>;

/// A content key an opener unwrapped. It is not `Clone`, and its bytes are zeroized on drop
/// (the inner `ContentKey` zeroizes); it never exposes them, only seals and opens.
///
/// ```compile_fail
/// use ndn_signer::OpenedKey;
/// fn copy(k: &OpenedKey) -> OpenedKey { k.clone() }
/// ```
pub struct OpenedKey(ContentKey);

impl OpenedKey {
    /// Wraps a key an opener unwrapped.
    pub fn new(ck: ContentKey) -> Self {
        Self(ck)
    }

    /// Opens `sealed` (`nonce ‖ tag ‖ ct`) bound to `aad`. A short input, another key, another
    /// AAD or a damaged byte is `FixRequest` 67 (`seal-tampered`).
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Refused> {
        let sealed = Sealed::from_bytes(sealed).map_err(tampered)?;
        self.0.open(&sealed, aad).map_err(tampered)
    }

    /// Seals `plaintext` bound to `aad` under a fresh random nonce: `nonce ‖ tag ‖ ct`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Bytes {
        self.0.seal(plaintext, aad).to_bytes()
    }

    /// This key wrapped to the reader key `reader` bound to `aad`, as a key packet's
    /// `WRAPPED` ([`ndn_security::wrap_key_packet`]): how an owner gives a reader a content
    /// key it holds (a pending reader, history) without the key leaving this type.
    /// `FixRequest` 14 for a non-canonical or low-order `reader`.
    pub fn wrap_to(
        &self,
        reader: &[u8; 32],
        aad: &[u8],
    ) -> Result<[u8; ndn_security::WRAPPED_LEN], Refused> {
        ndn_security::wrap_key_packet(reader, &self.0, aad)
    }
}

fn tampered(e: ConfidentialityError) -> Refused {
    Refused {
        reason: Reason::new(NextStep::FixRequest, 67),
        why: format!(
            "seal-tampered: a relabelled or damaged sealed value ({e}); fetch the value again"
        ),
        retry_after_ms: None,
    }
}

/// What an opener gives for a key packet. A wait is not a refusal (ndf_8).
pub enum Unwrapped {
    /// The key packet opened.
    Key(OpenedKey),
    /// Not yet provable here: the caller fetches each Name in `want`, then asks again.
    Unproven {
        /// The Names whose Data would let the opener decide.
        want: Vec<Name>,
    },
}

/// Opens key packets (the wire of one Data) for a reader. M4's refusals pass through unchanged.
pub trait KeyOpener: Send + Sync {
    /// Opens `key_packet` to its content key, or says what to fetch first, or refuses.
    fn unwrap<'a>(&'a self, key_packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>>;

    /// This person's reader tags under a list version's tag key `t_pub`, in the order
    /// `unwrap` tries its keys: the `<B>` components under which its key packets lie, so a
    /// caller fetches and unwraps exactly its own packet. Computed from the person's private
    /// keys only; a tag of another person is never testable here.
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>>;
}
