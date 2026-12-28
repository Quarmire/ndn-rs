//! What a code's secret gives: the token an ask names it by, the key that seals an ask and the
//! key that seals its answer. Each key is made for one inviting device, and what it seals is
//! bound to the ask's token or its whole name, so nothing opens in another's place.

use bytes::Bytes;
use hkdf::Hkdf;
use ndn_packet::Name;
use ndn_pair_code::{SECRET_LEN, hint_token};
use ndn_security::ContentKey;
use ndn_security::confidentiality::Sealed;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The keys of one code of one device.
pub(crate) struct CodeKeys {
    device: Name,
    pub(crate) token: [u8; 16],
    ask: ContentKey,
    answer: ContentKey,
}

fn derive(secret: &[u8; SECRET_LEN], label: &[u8], device: &Name) -> ContentKey {
    let mut key = Zeroizing::new([0u8; 32]);
    let name = device.encode_to_tlv();
    Hkdf::<Sha256>::new(None, secret)
        .expand_multi_info(&[label, &name], &mut *key)
        .expect("32 octets is a length HKDF gives");
    ContentKey::from_bytes(*key)
}

fn open(key: &ContentKey, sealed: &[u8], aad: &[u8]) -> Option<Bytes> {
    let sealed = Sealed::from_bytes(sealed).ok()?;
    key.open(&sealed, aad).ok().map(Bytes::from)
}

impl CodeKeys {
    /// Of the code with `secret` that `device` made.
    pub(crate) fn new(secret: &[u8; SECRET_LEN], device: &Name) -> CodeKeys {
        CodeKeys {
            device: device.clone(),
            token: hint_token(secret),
            ask: derive(secret, b"ndn-join/ask/1", device),
            answer: derive(secret, b"ndn-join/answer/1", device),
        }
    }

    fn ask_aad(&self) -> Vec<u8> {
        let mut aad = self.device.encode_to_tlv().to_vec();
        aad.extend_from_slice(&self.token);
        aad
    }

    pub(crate) fn seal_ask(&self, plain: &[u8]) -> Bytes {
        self.ask.seal(plain, &self.ask_aad()).to_bytes()
    }

    pub(crate) fn open_ask(&self, sealed: &[u8]) -> Option<Bytes> {
        open(&self.ask, sealed, &self.ask_aad())
    }

    /// The answer to the ask of the full name `ask`.
    pub(crate) fn seal_answer(&self, plain: &[u8], ask: &Name) -> Bytes {
        self.answer.seal(plain, &ask.encode_to_tlv()).to_bytes()
    }

    pub(crate) fn open_answer(&self, sealed: &[u8], ask: &Name) -> Option<Bytes> {
        open(&self.answer, sealed, &ask.encode_to_tlv())
    }
}
